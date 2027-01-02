// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require dom';
'require form';
'require poll';
'require rpc';
'require uci';
'require ui';
'require view';
'require tools.firewall as fwtool';

const POLL_INTERVAL = 5;

const getStatus = rpc.declare({ object: 'honkgate', method: 'status', reject: true });
const getVersion = rpc.declare({ object: 'honkgate', method: 'version', reject: true });
const getHostHints = rpc.declare({ object: 'luci-rpc', method: 'getHostHints', expect: { '': {} } });
const getNetworkDevices = rpc.declare({ object: 'luci-rpc', method: 'getNetworkDevices', expect: { '': {} } });
const dumpInterfaces = rpc.declare({ object: 'network.interface', method: 'dump', expect: { interface: [] } });
const updateGeo = rpc.declare({ object: 'honkgate', method: 'update_geo', reject: true });
const checkNodes = rpc.declare({ object: 'honkgate', method: 'check_nodes', params: [ 'payload' ], reject: true });

const STATUS_CSS = `
.hg-bar { display: flex; flex-wrap: wrap; gap: 8px 40px; padding: 10px 0; }
.hg-bar .k { font-size: 12px; opacity: .65; }
.hg-bar .v { font-size: 14px; font-weight: bold; margin-top: 2px; }
.hg-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; background: currentColor; }
.hg-ok { color: #16a34a; }
.hg-err { color: #dc2626; }
.hg-muted { opacity: .6; }
.hg-warns { margin-top: 4px; font-size: 13px; }
.hg-warns p { margin: 2px 0; }
.hg-warns:empty { display: none; }
`;

function formatMtime(epoch) {
	const d = new Date(epoch * 1000);
	const pad = (n) => String(n).padStart(2, '0');
	return '%d-%s-%s %s:%s'.format(d.getFullYear(), pad(d.getMonth() + 1), pad(d.getDate()), pad(d.getHours()), pad(d.getMinutes()));
}

function shortVersion(raw) {
	const line = (raw || '').split('\n')[0].trim();
	if (!line)
		return _('Not found');
	const m = line.match(/v?\d+\.\d+\.\d+[\w.-]*/i);
	return m ? m[0] : line;
}

function rpcError(res, fallback) {
	const detail = typeof res?.detail === 'string' ? res.detail.trim() : '';
	const lines = detail ? detail.split('\n').map(l => _(l)) : [];
	return [ res?.message ? _(res.message) : fallback, ...lines ].filter(Boolean).join('\n');
}

function filterRouterHosts(hosts, devices) {
	const local = new Set();
	for (const d of Object.values(devices || {})) {
		if (d?.mac) local.add(d.mac.toUpperCase());
		for (const a of [ ...(d?.ipaddrs || []), ...(d?.ip6addrs || []) ])
			if (a?.address) local.add(a.address.toLowerCase());
	}
	return Object.fromEntries(Object.entries(hosts || {}).flatMap(([ mac, info ]) => {
		if (local.has(mac.toUpperCase())) return [];
		const ipaddrs = (info?.ipaddrs || []).filter(ip => !local.has(ip.toLowerCase()));
		const ip6addrs = (info?.ip6addrs || []).filter(ip => !local.has(ip.toLowerCase()));
		if ((info?.ipaddrs?.length || info?.ip6addrs?.length) && !ipaddrs.length && !ip6addrs.length) return [];
		return [[ mac, Object.assign({}, info, { ipaddrs, ip6addrs }) ]];
	}));
}

return view.extend({
	load() {
		return Promise.all([
			L.resolveDefault(getStatus(), null),
			L.resolveDefault(getVersion(), null),
			uci.load('honkgate'),
			L.resolveDefault(getHostHints(), {}),
			L.resolveDefault(getNetworkDevices(), {}),
			L.resolveDefault(dumpInterfaces(), [])
		]);
	},

	render([ statusRes, verRes, , rawHosts, devices, ifaces ]) {
		const hosts = filterRouterHosts(rawHosts, devices);
		const barStateEl = E('div', { 'class': 'v' }, '—');
		const barPanelEl = E('div', { 'class': 'v' }, '—');
		const barGeoEl = E('div', { 'class': 'v' }, '—');
		const barVerEl = E('div', { 'class': 'v' }, verRes?.ok ? shortVersion(verRes.version) : _('Unknown'));
		const warnEl = E('div', { 'class': 'hg-warns' });
		let geoUpdating = false;
		let geoAutoUpdating = false;
		let geoAutoNotice = null;
		let geoUpdateBtn = null;
		let geoStateEl = null;
		let geoStateContent = '—';
		let geoBtnText = _('Update data');

		const setGeoNotice = (message, type) => {
			if (geoAutoNotice?.parentNode)
				geoAutoNotice.parentNode.removeChild(geoAutoNotice);
			geoAutoNotice = message ? ui.addNotification(null, E('p', message), type) : null;
		};

		const setGeoState = (content, btnText) => {
			geoStateContent = content;
			if (btnText)
				geoBtnText = btnText;
			if (geoStateEl)
				dom.content(geoStateEl, content);
			if (geoUpdateBtn) {
				geoUpdateBtn.textContent = geoBtnText;
				geoUpdateBtn.disabled = geoUpdating || geoAutoUpdating;
			}
		};

		const badge = (cls, text, dot = true) => E('span', { 'class': cls },
			dot ? [ E('span', { 'class': 'hg-dot' }), text ] : text);

		const statusItem = (label, valEl) => E('div', {}, [
			E('div', { 'class': 'k' }, label),
			valEl
		]);

		const renderStatus = (st) => {
			if (st == null) {
				geoAutoUpdating = false;
				dom.content(barStateEl, badge('hg-muted', _('Unknown')));
				dom.content(barPanelEl, '—');
				dom.content(barGeoEl, '—');
				setGeoState('—', _('Update data'));
				dom.content(warnEl, '');
				return;
			}
			dom.content(barStateEl, badge(st.running ? 'hg-ok' : 'hg-err', st.running ? _('Running') : _('Stopped')));
			dom.content(barPanelEl, st.panel_enabled ? _('Enabled') : badge('hg-muted', _('Disabled'), false));

			const nextAuto = !!st.geo_auto_updating;
			if (nextAuto && !geoAutoUpdating)
				setGeoNotice(_('Please wait for the proxy to become ready; Geo data will be downloaded and hot-reloaded automatically...'), 'info');
			else if (!nextAuto && geoAutoUpdating)
				setGeoNotice(st.geo_ready
					? _('Geo data updated and hot-reloaded.')
					: (st.running ? _('Automatic Geo data download failed. Please check proxy connectivity or click "Download data" manually.') : null),
					st.geo_ready ? 'info' : 'warning');
			geoAutoUpdating = nextAuto;

			if (st.geo_ready) {
				const geoFullTime = st.geo_mtime ? formatMtime(st.geo_mtime) : '';
				const geoSrc = st.geo_source === 'data' ? _('Cached') : _('Installed');
				dom.content(barGeoEl, geoFullTime ? '%s · %s'.format(geoSrc, geoFullTime.slice(5)) : geoSrc);
				setGeoState(geoFullTime ? '%s · %s'.format(geoSrc, geoFullTime) : geoSrc, _('Update data'));
			} else if (geoAutoUpdating) {
				dom.content(barGeoEl, badge('hg-muted', _('Downloading...'), false));
				setGeoState(badge('hg-muted', _('Downloading...'), false), _('Download data'));
			} else {
				dom.content(barGeoEl, badge('hg-err', _('Not downloaded'), false));
				setGeoState(badge('hg-err', _('Not downloaded · Click the button on the left to download'), false), _('Download data'));
			}

			const warnings = [];
			if (st.core_installed === false)
				warnings.push(_('honk-core executable was not found at /usr/bin/honk-core.'));
			if (st.dae_running)
				warnings.push(_('dae is currently running. honk and dae share dae0/daens and cannot run at the same time — stop dae first.'));
			if (st.honk_running)
				warnings.push(_('Standalone honk service is running. Stop /etc/init.d/honk before enabling HonkGate.'));
			if (st.kernel_ok === false)
				warnings.push(_('Linux kernel 6.12+ is required for honk eBPF TC datapath (detected: %s).').format(st.kernel_release || _('Unknown')));
			if (st.btf_ok === false)
				warnings.push(_('Kernel BTF is missing (/sys/kernel/btf/vmlinux or /usr/lib/debug/boot/vmlinux). Install vmlinux-btf for your kernel.'));
			if (st.cgroup2_ok === false)
				warnings.push(_('cgroup v2 is not mounted at /sys/fs/cgroup.'));

			dom.content(warnEl, warnings.map(msg => E('p', {}, msg)));
		};

		const syncStatus = () => L.resolveDefault(getStatus(), null).then(st => renderStatus(st?.ok ? st : null));

		renderStatus(statusRes?.ok ? statusRes : null);

		const createUpdateGeoWidget = () => {
			geoUpdateBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'disabled': (geoUpdating || geoAutoUpdating) ? '' : null,
				'click': ui.createHandlerFn(this, async () => {
					geoUpdating = true;
					setGeoNotice(null);
					try {
						const res = await updateGeo();
						if (!res?.ok)
							throw new Error(rpcError(res, _('Could not update Geo data.')));
						await syncStatus();
						const statusMsg = {
							unchanged: _('Geo data is already up to date.'),
							reloaded: _('Geo data updated and hot-reloaded.'),
							restarted: _('Geo data updated and HonkGate restarted to apply.'),
							saved: _('Geo data downloaded and saved.'),
							updated: _('Geo data updated. Restart HonkGate to apply.')
						};
						const status = res.status || (res.unchanged ? 'unchanged' : 'updated');
						ui.addNotification(null, E('p', statusMsg[status] || statusMsg.updated),
							status === 'updated' ? 'warning' : 'info')
							.scrollIntoView({ block: 'nearest' });
					}
					catch (e) {
						ui.addNotification(null, E('p', e.message), 'danger')
							.scrollIntoView({ block: 'nearest' });
					}
					finally {
						geoUpdating = false;
						if (geoUpdateBtn)
							geoUpdateBtn.disabled = geoAutoUpdating;
					}
				})
			}, geoBtnText);
			geoStateEl = E('span', {});
			dom.content(geoStateEl, geoStateContent);
			return E('div', { 'style': 'display:flex; align-items:center; gap:.75em; flex-wrap:wrap' }, [ geoUpdateBtn, geoStateEl ]);
		};

		const m = new form.Map('honkgate', 'HonkGate', 'minimal LuCI app for honk');
		const statusSection = E('div', { 'class': 'cbi-section' }, [
			E('style', [ STATUS_CSS ]),
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'hg-bar' }, [
					statusItem(_('Running status'), barStateEl),
					statusItem(_('Panel'), barPanelEl),
					statusItem(_('Geo data'), barGeoEl),
					statusItem(_('honk-core version'), barVerEl)
				]),
				warnEl
			])
		]);
		const bar = m.section(form.NamedSection, '_status');
		bar.anonymous = true;
		bar.render = () => statusSection;

		const s = m.section(form.NamedSection, 'config', 'honkgate');
		s.tab('general', _('Basic settings'));
		s.tab('access', _('Access control'));

		let o;
		o = s.taboption('general', form.Flag, 'enabled', _('Proxy switch'),
			_('Enable HonkGate and start on boot.'));
		o.rmempty = false;

		o = s.taboption('general', form.MultiValue, 'listen_interfaces', _('LAN interfaces'),
			_('Select LAN/VLAN interfaces to attach honk eBPF TC hooks (unselected VLANs bypass proxy natively).'));
		const seenLan = new Set();
		const wanCandidates = [];
		const seenWan = new Set();
		for (const iface of ifaces || []) {
			const dev = iface?.l3_device || iface?.device;
			const name = iface?.interface || '';
			if (!dev || dev === 'lo' || dev === 'dae0' || name === 'loopback')
				continue;
			const isLan = /^lan/i.test(name);
			const isWan = /^wan/i.test(name) || (iface?.route || []).some(r => r?.mask === 0);
			if (isWan) {
				if (!seenWan.has(dev)) {
					seenWan.add(dev);
					wanCandidates.push([ dev, name ? '%s (%s)'.format(dev, name) : dev ]);
				}
				if (!isLan)
					continue;
			}
			if (seenLan.has(dev))
				continue;
			seenLan.add(dev);
			const label = name ? '%s (%s)'.format(dev, name) : dev;
			if (name === 'lan')
				o.default = dev;
			o.value(dev, label);
		}
		if (!seenLan.size) {
			seenLan.add('br-lan');
			o.value('br-lan', 'br-lan (lan)');
			o.default = 'br-lan';
		}
		const savedLan = uci.get('honkgate', 'config', 'listen_interfaces');
		for (const raw of Array.isArray(savedLan) ? savedLan : (savedLan ? String(savedLan).split(/[\s,]+/) : [])) {
			const dev = String(raw || '').trim();
			if (dev && !seenLan.has(dev)) {
				seenLan.add(dev);
				o.value(dev, dev);
			}
		}
		o.optional = false;
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'wan_interface', _('WAN interface'),
			_('Interface for router-originated traffic. Use "auto" to follow the default IPv4 route, or "none" for LAN-only proxying.'));
		o.value('auto', _('auto (default route)'));
		o.value('none', _('none (LAN-only)'));
		for (const [ dev, lbl ] of wanCandidates)
			o.value(dev, lbl);
		o.default = 'auto';
		o.rmempty = false;
		o.placeholder = 'auto';
		o.validate = function(section_id, value) {
			if (!section_id)
				return true;
			const tokens = Array.from(new Set(String(value || '').split(/[, \t\r\n]+/).map(t => t.trim()).filter(Boolean)));
			if (!tokens.length)
				return true;
			for (const tok of tokens) {
				const lower = tok.toLowerCase();
				if (lower === 'auto' || lower === 'none') {
					if (tokens.length > 1)
						return _('WAN interface "%s" cannot be combined with other interfaces.').format(tok);
					continue;
				}
				if (lower === 'lo' || tok === 'dae0')
					return _('Invalid WAN interface "%s" (cannot use lo or dae0).').format(tok);
				if (!/^[a-zA-Z0-9_.-]{1,15}$/.test(tok))
					return _('Invalid WAN interface name "%s".').format(tok);
			}
			return true;
		};

		o = s.taboption('general', form.ListValue, 'dial_mode', _('Dial mode'),
			_('How honk discovers and dials destination domains (domain++ is recommended for best split-routing accuracy).'));
		o.value('domain++', 'domain++');
		o.value('domain+', 'domain+');
		o.value('domain', 'domain');
		o.value('ip', 'ip');
		o.default = 'domain++';
		o.rmempty = false;

		o = s.taboption('general', form.DummyValue, '_update_geo', _('Geo data'),
			_('Downloads latest GeoIP and GeoSite data to cache (/etc/honkgate/data/) with SHA-256 verification and hot-reloads automatically when running.'));
		o.cfgvalue = createUpdateGeoWidget;

		o = s.taboption('general', form.Flag, 'panel_enabled', _('Dashboard'),
			_('Enable Clash-compatible API and Zashboard web UI (assets are downloaded automatically on first use).'));
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'panel_port', _('Listen port'));
		o.datatype = 'range(1,65535)';
		o.default = '9090';
		o.placeholder = '9090';
		o.rmempty = false;
		o.retain = true;
		o.depends('panel_enabled', '1');

		o = s.taboption('general', form.Value, 'panel_secret', _('Access secret'),
			_('Required to authenticate dashboard API access (at least 8 characters recommended so honk redacts it in logs).'));
		o.password = true;
		o.retain = true;
		o.depends('panel_enabled', '1');
		o.validate = function(section_id, value) {
			if (!section_id || this.section.formvalue(section_id, 'panel_enabled') !== '1')
				return true;
			const secret = String(value || '');
			if (!secret.trim())
				return _('Access secret cannot be empty when the dashboard is enabled.');
			if (/(^|[^\\])(\\\\)*\\$/.test(secret))
				return _('Access secret cannot end with a trailing backslash.');
			if (secret.includes("'") && secret.includes('"'))
				return _('Access secret cannot contain both single and double quotes.');
			return true;
		};

		o = s.taboption('general', form.Button, '_open_panel', _('Web UI'));
		o.inputstyle = 'action';
		o.inputtitle = _('Open', 'Dashboard');
		o.depends('panel_enabled', '1');
		o.onclick = function(ev, section_id) {
			const port = (this.section.formvalue(section_id, 'panel_port') || '9090').trim();
			const host = location.hostname.includes(':') && !location.hostname.startsWith('[')
				? '[' + location.hostname + ']' : location.hostname;
			window.open('http://' + host + ':' + port + '/ui/', '_blank', 'noopener,noreferrer');
		};

		// Access control tab
		o = s.taboption('access', form.ListValue, 'acl_mode', _('Control mode'),
			_('Control which LAN devices use honk via routing rules by MAC, IPv4, IPv6, or CIDR.'));
		o.value('all', _('All LAN devices'));
		o.value('bypass', _('Bypass listed devices'));
		o.value('proxy', _('Proxy listed devices only'));
		o.default = 'all';
		o.rmempty = false;

		o = fwtool.addMACOption(s, 'access', 'acl_mac', _('MAC addresses'), null, hosts || {});
		o.modalonly = false;
		o.retain = true;
		o.depends('acl_mode', /^(bypass|proxy)$/);

		o = fwtool.addIPOption(s, 'access', 'acl_ipv4', _('IPv4 addresses'), null, 'ipv4', hosts || {}, true);
		o.datatype = 'or(ip4addr, cidr4)';
		o.modalonly = false;
		o.retain = true;
		o.depends('acl_mode', /^(bypass|proxy)$/);

		o = fwtool.addIPOption(s, 'access', 'acl_ipv6', _('IPv6 addresses'), null, 'ipv6', hosts || {}, true);
		o.datatype = 'or(ip6addr, cidr6)';
		o.modalonly = false;
		o.retain = true;
		o.depends('acl_mode', /^(bypass|proxy)$/);

		o = fwtool.addMACOption(s, 'access', 'global_clients', _('Global proxy clients'),
			_('Skip mainland bypass rules and route all non-private traffic via proxy for listed devices (MAC, IPv4, IPv6, or CIDR). Leave empty to disable.'), hosts || {});
		o.datatype = 'or(macaddr, ip4addr, cidr4, ip6addr, cidr6)';
		o.modalonly = false;
		o.optional = true;
		o.placeholder = _('-- add MAC or IP --');

		this.handleSave = (ev) => {
			if (s.formvalue('config', 'acl_mode') === 'bypass') {
				const arr = (f) => { const v = s.formvalue('config', f); return Array.isArray(v) ? v : v ? [v] : []; };
				const norm = (v) => String(v || '').trim().toLowerCase();
				const blocked = new Set([ ...arr('acl_mac'), ...arr('acl_ipv4'), ...arr('acl_ipv6') ].map(norm).filter(Boolean));
				const conflict = arr('global_clients').find((v) => blocked.has(norm(v)));
				if (conflict)
					return Promise.reject(new Error(_('Conflicts with bypass list: %s').format(conflict)));
			}
			return m.save(async () => {
				if (uci.get('honkgate', 'config', 'enabled') !== '1')
					return;
				const nodes = uci.sections('honkgate', 'node');
				const subs = uci.sections('honkgate', 'subscription');
				const hasEnabled = nodes.some(n => n.enabled !== '0') || subs.some(sb => sb.enabled !== '0');
				if (!hasEnabled)
					throw new Error(_('Enable at least one proxy node or subscription on the Node management page first.'));
				const payload = JSON.stringify({
					listen_interfaces: uci.get('honkgate', 'config', 'listen_interfaces') || [],
					wan_interface: uci.get('honkgate', 'config', 'wan_interface') ?? 'auto',
					dial_mode: uci.get('honkgate', 'config', 'dial_mode') || 'domain++',
					panel_enabled: uci.get('honkgate', 'config', 'panel_enabled') || '0',
					panel_port: uci.get('honkgate', 'config', 'panel_port') || '9090',
					panel_secret: uci.get('honkgate', 'config', 'panel_secret') || '',
					log_level: uci.get('honkgate', 'config', 'log_level') || 'info',
					acl_mode: uci.get('honkgate', 'config', 'acl_mode') || 'all',
					acl_mac: uci.get('honkgate', 'config', 'acl_mac') || [],
					acl_ipv4: uci.get('honkgate', 'config', 'acl_ipv4') || [],
					acl_ipv6: uci.get('honkgate', 'config', 'acl_ipv6') || [],
					global_clients: uci.get('honkgate', 'config', 'global_clients') || [],
					nodes,
					subscriptions: subs
				});
				const chk = await checkNodes(payload);
				if (!chk?.ok)
					throw new Error(rpcError(chk, _('Configuration validation failed.')));
			});
		};

		poll.add(() => document.hidden ? Promise.resolve() : syncStatus(), POLL_INTERVAL);

		return m.render();
	}
});
