'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const bus = connect();
const core = '/usr/bin/honk-core';
const helper = '/usr/share/honkgate/config-helper.uc';
const init = '/etc/init.d/honkgate';
const directory = '/etc/honkgate';
const dataDir = directory + '/data';
const config = directory + '/config.dae';
const template = '/usr/share/honkgate/config.default.dae';
const maxSize = 48 * 1024;
let saving = false;
let updatingGeo = false;

function failure(message, detail) {
	return { ok: false, message, detail };
}

function exec(command, params, done) {
	return bus.defer('file', 'exec', { command, params }, (code, result) => done(code == 0 ? result : null));
}

function checkKernel() {
	const rel = trim(fs.readfile('/proc/sys/kernel/osrelease', 128) ?? '');
	const m = match(rel, /^([0-9]+)\.([0-9]+)/);
	const ok = m != null && (int(m[1]) > 6 || (int(m[1]) == 6 && int(m[2]) >= 12));
	return { release: rel, ok };
}

function checkGeoData() {
	const candidates = [
		{ dir: dataDir, source: 'data' },
		{ dir: '/usr/share/honk', source: 'system' },
		{ dir: '/usr/share/dae', source: 'system' },
		{ dir: '/usr/share/v2ray', source: 'system' }
	];
	for (let c in candidates) {
		const ipStat = fs.stat(c.dir + '/geoip.dat');
		const siteStat = fs.stat(c.dir + '/geosite.dat');
		if (ipStat?.size && siteStat?.size) {
			const mtime = (ipStat.mtime ?? 0) > (siteStat.mtime ?? 0) ? ipStat.mtime : siteStat.mtime;
			return { ready: true, source: c.source, mtime: mtime || null };
		}
	}
	return { ready: false, source: '', mtime: null };
}

function hasRunningInstance(serviceObj) {
	if (type(serviceObj?.instances) != 'object')
		return false;
	for (let k in keys(serviceObj.instances)) {
		if (serviceObj.instances[k]?.running)
			return true;
	}
	return false;
}

function countEnabledSources(uci) {
	let nodes = 0;
	let subs = 0;
	uci.foreach('honkgate', 'node', sec => {
		if (sec?.enabled != '0')
			nodes++;
	});
	uci.foreach('honkgate', 'subscription', sec => {
		if (sec?.enabled != '0')
			subs++;
	});
	return { nodes, subs };
}

function formatValidationError(result) {
	const log = substr((result.stderr ?? '') + (result.stdout ?? ''), 0, 4096);
	const error = failure('HonkGate configuration validation failed.', replace(log, /\x1b\[[0-9;]*m/g, ''));
	error.invalid = true;
	return error;
}

function validateConfig(source, runtime, opts, done) {
	const params = [ helper, 'prepare' ];
	if (opts?.skeleton)
		push(params, '--skeleton');
	if (opts?.override) {
		push(params, '--override');
		push(params, opts.override);
	}
	push(params, source, runtime);

	return exec('/usr/bin/ucode', params, prep => {
		if (!prep)
			return done(failure('Could not run configuration validation, or validation timed out.'));
		if (prep.code != 0)
			return done(formatValidationError(prep));
		done(null);
	});
}

function status(request) {
	return bus.defer('service', 'list', {}, (code, state) => {
		if (code != 0)
			return request.reply(failure('Could not read procd service status.'));

		const instance = state?.honkgate?.instances?.main;
		const geoAutoUpdating = !!state?.honkgate?.instances?.geo_init?.running;
		const uci = cursor();
		const logLevel = uci.get('honkgate', 'config', 'log_level');
		const counts = countEnabledSources(uci);
		const kernel = checkKernel();
		const geo = checkGeoData();
		const btfOk = fs.stat('/sys/kernel/btf/vmlinux') != null || fs.stat('/usr/lib/debug/boot/vmlinux') != null;
		const cgroup2Ok = fs.stat('/sys/fs/cgroup/cgroup.controllers') != null;

		request.reply({
			ok: true,
			running: !!instance?.running,
			pid: instance?.running ? instance.pid : null,
			enabled: uci.get('honkgate', 'config', 'enabled') == '1',
			log_level: index([ 'error', 'warn', 'info', 'debug' ], logLevel) >= 0 ? logLevel : 'info',
			panel_enabled: uci.get('honkgate', 'config', 'panel_enabled') == '1',
			configured: (counts.nodes + counts.subs) > 0,
			core_installed: fs.access(core, 'x'),
			geo_ready: geo.ready,
			geo_source: geo.source,
			geo_mtime: geo.mtime,
			geo_auto_updating: geoAutoUpdating,
			kernel_release: kernel.release,
			kernel_ok: kernel.ok,
			btf_ok: btfOk,
			cgroup2_ok: cgroup2Ok,
			dae_running: hasRunningInstance(state?.dae),
			honk_running: hasRunningInstance(state?.honk)
		});
	}) ?? failure('Could not read procd service status.');
}

function version(request) {
	if (!fs.access(core, 'x'))
		return { ok: true, version: '' };

	return exec(core, [ '--version' ], result => {
		request.reply(result?.code == 0
			? { ok: true, version: trim(result.stdout ?? '') }
			: failure('Could not read honk-core version.'));
	}) ?? failure('Could not read honk-core version.');
}

function readConfig(request) {
	const saved = !request.args.defaults && fs.stat(config) != null;
	const content = fs.readfile(saved ? config : template, maxSize + 1);

	if (content == null)
		return failure('Could not read the configuration file.');
	if (length(content) > maxSize)
		return failure('The configuration file exceeds the 48 KiB web editor limit.');

	return { ok: true, content };
}

function mkStaging(pattern, files) {
	const p = fs.popen('/bin/mktemp -d ' + pattern);
	const dir = p ? trim(p.read('line') ?? '') : '';
	if (!p || p.close() != 0 || !length(dir))
		return null;
	return {
		dir,
		cleanup: result => {
			for (let f in files) fs.unlink(dir + '/' + f);
			fs.rmdir(dir);
			saving = false;
			return result;
		}
	};
}

function validateInput(request, save) {
	const content = request.args.content;
	if (saving)
		return failure('Another configuration check is already in progress. Please try again shortly.');
	if (type(content) != 'string' || !length(trim(content)) || index(content, chr(0)) >= 0)
		return failure('Enter valid DAE configuration text.');
	if (length(content) > maxSize)
		return failure('The configuration file exceeds the 48 KiB web editor limit.');

	if (!fs.stat(directory) && !fs.mkdir(directory, 0o700))
		return failure('Could not create the configuration directory.');

	const st = mkStaging('/etc/honkgate/.stage.XXXXXX', [ 'runtime.dae', 'config.dae' ]);
	if (!st)
		return failure('Could not create a temporary directory.');

	const candidate = st.dir + '/config.dae';
	const runtime = st.dir + '/runtime.dae';
	if (fs.writefile(candidate, content) != length(content) || !fs.chmod(candidate, 0o600))
		return st.cleanup(failure('Could not write the temporary configuration file.'));

	saving = true;
	const deferred = validateConfig(candidate, runtime, { skeleton: true }, error => {
		if (error)
			return request.reply(st.cleanup(error));

		if (save && !fs.rename(candidate, config))
			return request.reply(st.cleanup(failure('Could not save the configuration file.')));

		request.reply(st.cleanup(save ? { ok: true, content } : { ok: true }));
	});
	return deferred ?? st.cleanup(failure('Could not run configuration validation, or validation timed out.'));
}

function checkNodes(request) {
	const payload = request.args.payload;
	if (saving)
		return failure('Another configuration check is already in progress. Please try again shortly.');
	if (type(payload) != 'string' || !length(trim(payload)) || index(payload, chr(0)) >= 0)
		return failure('Invalid validation payload.');
	if (length(payload) > maxSize * 4)
		return failure('Validation payload exceeds size limit.');

	let parsed;
	try {
		parsed = json(payload);
	} catch (e) {
		return failure('Invalid validation payload.');
	}
	if (type(parsed) != 'object')
		return failure('Invalid validation payload.');

	const source = fs.stat(config)?.size ? config : template;
	if (!fs.stat(source)?.size)
		return failure('Could not read the configuration file.');

	const st = mkStaging('/tmp/.honkgate-check.XXXXXX', [ 'runtime.dae', 'override.json' ]);
	if (!st)
		return failure('Could not create a temporary directory.');

	const overridePath = st.dir + '/override.json';
	const runtime = st.dir + '/runtime.dae';
	if (fs.writefile(overridePath, payload) != length(payload) || !fs.chmod(overridePath, 0o600))
		return st.cleanup(failure('Could not write the temporary configuration file.'));

	saving = true;
	const deferred = validateConfig(source, runtime, { override: overridePath, skeleton: !!parsed.skeleton }, error => {
		if (error)
			return request.reply(st.cleanup(error));
		request.reply(st.cleanup({ ok: true }));
	});
	return deferred ?? st.cleanup(failure('Could not run configuration validation, or validation timed out.'));
}

function setLogLevel(request) {
	const level = lc(trim('' + (request.args.level ?? '')));
	if (index([ 'error', 'warn', 'info', 'debug' ], level) < 0)
		return failure('Invalid log level.');

	const saveDir = '/tmp/.honkgate-uci';
	fs.mkdir(saveDir, 0o700);
	const uci = cursor('/etc/config', saveDir);
	uci.load('honkgate');
	uci.set('honkgate', 'config', 'log_level', level);
	const ok = uci.commit('honkgate');
	fs.unlink(saveDir + '/honkgate');
	if (!ok)
		return failure('Could not save log level.');

	const restartErr = detail => ({ ok: false, message: 'Log level saved, but service restart failed.', detail, saved: true, level });

	return bus.defer('service', 'list', { name: 'honkgate' }, (code, state) => {
		const running = code == 0 && !!state?.honkgate?.instances?.main?.running;
		if (!running)
			return request.reply({ ok: true, level, restarted: false });

		if (!exec(init, [ 'restart' ], result => {
			const detail = trim((result?.stderr ?? '') + (result?.stdout ?? ''));
			request.reply(result?.code == 0
				? { ok: true, level, restarted: true }
				: restartErr(substr(detail, 0, 4096)));
		}))
			request.reply(restartErr());
	}) ?? { ok: true, level, restarted: false };
}

function connectionCheck(request) {
	const urls = {
		baidu: 'https://www.baidu.com',
		google: 'https://www.google.com/generate_204'
	};
	const url = urls[request.args.site];
	if (!url)
		return failure('Invalid test target.');

	return exec('/bin/uclient-fetch', [ '-4', '-q', '-T', '5', '-O', '/dev/null', url ], result => {
		request.reply({ ok: true, result: result?.code == 0 });
	}) ?? failure('Could not run connectivity check.');
}

function updateGeo(request) {
	if (updatingGeo)
		return failure('A Geo data update is already in progress. Please try again shortly.');

	updatingGeo = true;
	return bus.defer('service', 'list', { name: 'honkgate' }, (code, state) => {
		if (code == 0 && state?.honkgate?.instances?.geo_init?.running) {
			updatingGeo = false;
			return request.reply(failure('A Geo data update is already in progress. Please try again shortly.'));
		}
		if (!exec(init, [ 'update_geo' ], result => {
			updatingGeo = false;
			if (!result || result.code != 0)
				return request.reply(failure('Could not update Geo data.', trim(result?.stderr ?? '')));
			const status = trim(result.stdout ?? '') || 'updated';
			request.reply({ ok: true, status, unchanged: status == 'unchanged' });
		})) {
			updatingGeo = false;
			request.reply(failure('Could not update Geo data.'));
		}
	}) ?? ((updatingGeo = false), failure('Could not update Geo data.'));
}

function serviceAction(request) {
	const action = request.args.action;
	if (index([ 'start', 'stop', 'restart', 'reload', 'hot_reload', 'clear_log', 'clear_honk_log' ], action) < 0)
		return failure('Invalid service action.');

	if (action == 'start' || action == 'restart' || action == 'reload' || action == 'hot_reload') {
		if (!fs.access(core, 'x'))
			return failure('honk-core was not found.');
		const counts = countEnabledSources(cursor());
		if ((counts.nodes + counts.subs) == 0)
			return failure('Enable at least one proxy node or subscription on the Node management page first.');
	}

	return exec(init, [ action ], result => {
		const detail = trim((result?.stderr ?? '') + (result?.stdout ?? ''));
		request.reply(result?.code == 0 ? { ok: true } : failure('Service action failed.', substr(detail, 0, 4096)));
	}) ?? failure('Service action failed.');
}

return {
	honkgate: {
		status: { call: status },
		version: { call: version },
		connection_check: { args: { site: '' }, call: connectionCheck },
		update_geo: { call: updateGeo },
		read_config: { args: { defaults: false }, call: readConfig },
		check_config: { args: { content: '' }, call: request => validateInput(request, false) },
		save_config: { args: { content: '' }, call: request => validateInput(request, true) },
		check_nodes: { args: { payload: '' }, call: checkNodes },
		set_log_level: { args: { level: '' }, call: setLogLevel },
		service_action: { args: { action: '' }, call: serviceAction }
	}
};
