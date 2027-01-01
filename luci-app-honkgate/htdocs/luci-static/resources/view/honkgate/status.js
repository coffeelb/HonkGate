// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require dom';
'require fs';
'require poll';
'require rpc';
'require ui';
'require view';

const POLL_INTERVAL = 5;
const HONKGATE_LOG_FILE = '/var/log/honkgate/honkgate.log';
const HONK_LOG_FILE = '/var/log/honkgate/honk.log';
const LOG_CONTROL_RE = /\x1b\[[0-9;]*m|[\x00-\x08\x0b-\x1f\x7f]/g;

const checkConn = rpc.declare({
	object: 'honkgate',
	method: 'connection_check',
	params: [ 'site' ],
	reject: true
});
const serviceAction = rpc.declare({
	object: 'honkgate',
	method: 'service_action',
	params: [ 'action' ],
	reject: true
});
const getStatus = rpc.declare({
	object: 'honkgate',
	method: 'status',
	reject: true
});
const setLogLevel = rpc.declare({
	object: 'honkgate',
	method: 'set_log_level',
	params: [ 'level' ],
	reject: true
});

const STATUS_CSS = `
.hg-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.hg-conn { gap: 10px 26px; padding: 10px 14px 1rem; }
.hg-pill { padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: color-mix(in srgb, currentColor 13%, transparent); }
.hg-ok { color: #16a34a; }
.hg-err { color: #ef4444; }
.hg-muted { opacity: .65; }
.hg-label { font-size: 12px; font-weight: normal; opacity: .7; }
.hg-err-box:empty { display: none; }
.hg-log { margin: 0; padding: .5rem; max-height: 280px; overflow: auto; word-break: break-all; }
`;

async function readLogFile(path) {
	try {
		const text = await fs.read_direct(path, 'text');
		return text.replace(LOG_CONTROL_RE, '').trimEnd();
	}
	catch (error) {
		if (error.name === 'NotFoundError')
			return '';

		throw error;
	}
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load() {
		return L.resolveDefault(getStatus(), null);
	},

	render(statusRes) {
		let savedLevel = statusRes?.ok && statusRes.log_level ? statusRes.log_level : 'info';

		const createLogPanel = (meta, extraActions, showRefreshHint = false) => {
			let pending = null;
			const errorEl = E('p', { 'class': 'alert-message error hg-err-box', 'role': 'status' });
			const logEl = E('pre', { 'class': 'hg-log' });

			const renderText = (text, forceBottom) => {
				const nextText = text || _('No log entries yet.');
				if (!forceBottom && logEl.textContent === nextText)
					return;

				const atBottom = forceBottom || (logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 20);
				logEl.textContent = nextText;
				if (atBottom)
					logEl.scrollTop = logEl.scrollHeight;
			};

			const sync = (forceBottom = false) => {
				if (pending && !forceBottom)
					return pending;

				const request = readLogFile(meta.file).then(text => {
					if (pending === request) {
						dom.content(errorEl, '');
						renderText(text, forceBottom);
					}
				}).catch(error => {
					if (pending === request) {
						const message = _('Unable to read the log.');
						logEl.textContent = '';
						dom.content(errorEl, error.message ? message + ' ' + error.message : message);
					}
				}).finally(() => {
					if (pending === request)
						pending = null;
				});
				pending = request;
				return request;
			};

			const clearBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button',
				'click': ui.createHandlerFn(this, async () => {
					try {
						const res = await serviceAction(meta.clearAction);
						if (!res?.ok)
							throw new Error([ res?.message ? _(res.message) : _('Service action failed.'), res?.detail ].filter(Boolean).join('\n'));
						await sync(true);
					}
					catch (e) {
						ui.addNotification(null, E('p', e.message), 'danger');
					}
				})
			}, _('Clear log'));

			return {
				sync,
				el: E('div', { 'class': 'cbi-section' }, [
					E('h3', { 'class': 'hg-row' }, [
						meta.label,
						...(extraActions || []),
						clearBtn
					]),
					E('div', { 'class': 'cbi-section-node', 'style': 'padding: 10px' }, [
						errorEl,
						logEl,
						showRefreshHint ? E('div', { 'style': 'margin-top: 6px; text-align: right' },
							E('small', {}, _('Refresh every %d seconds.').format(POLL_INTERVAL))) : ''
					])
				])
			};
		};

		const levelSelect = E('select', {
			'class': 'cbi-input-select',
			'style': 'width:auto; min-width:90px',
			'aria-label': _('Log level'),
			'change': async () => {
				const nextLevel = levelSelect.value;
				levelSelect.disabled = true;
				try {
					const res = await setLogLevel(nextLevel);
					if (res?.saved)
						savedLevel = res.level || nextLevel;
					if (!res?.ok)
						throw new Error([ res?.message ? _(res.message) : _('Unable to update log level.'), res?.detail ].filter(Boolean).join('\n'));
					savedLevel = res.level || nextLevel;
					if (res.restarted) {
						await syncLogs(true);
						ui.addNotification(null, E('p', _('Log level updated and HonkGate restarted.')), 'info');
					} else {
						ui.addNotification(null, E('p', _('Log level updated.')), 'info');
					}
				}
				catch (e) {
					levelSelect.value = savedLevel;
					ui.addNotification(null, E('p', e.message), 'danger');
				}
				finally {
					levelSelect.disabled = false;
				}
			}
		}, [ 'error', 'warn', 'info', 'debug' ].map(lv => E('option', {
			'value': lv,
			'selected': lv === savedLevel ? 'selected' : null
		}, lv)));

		const honkgatePanel = createLogPanel({
			label: _('HonkGate log'),
			file: HONKGATE_LOG_FILE,
			clearAction: 'clear_log'
		});

		const honkPanel = createLogPanel({
			label: _('honk-core log'),
			file: HONK_LOG_FILE,
			clearAction: 'clear_honk_log'
		}, [
			E('span', { 'class': 'hg-label' }, _('Log level')),
			levelSelect
		], true);

		const syncLogs = (forceBottom = false) => Promise.all([
			honkgatePanel.sync(forceBottom),
			honkPanel.sync(forceBottom)
		]);

		const connItem = (label, site) => {
			const statusEl = E('span', { 'class': 'hg-pill hg-muted' }, _('unchecked'));
			const btn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'click': ui.createHandlerFn(this, async () => {
					btn.disabled = true;
					statusEl.className = 'hg-pill hg-muted';
					dom.content(statusEl, _('Checking...'));
					try {
						const res = await checkConn(site);
						if (!res?.ok)
							throw new Error(res?.message ? _(res.message) : _('failed'));
						statusEl.className = 'hg-pill ' + (res.result ? 'hg-ok' : 'hg-err');
						dom.content(statusEl, res.result ? _('passed') : _('failed'));
					}
					catch (e) {
						statusEl.className = 'hg-pill hg-err';
						dom.content(statusEl, _('failed'));
					}
					finally {
						btn.disabled = false;
					}
				})
			}, _('Check', 'Connection check'));

			return E('div', { 'class': 'hg-row' }, [
				E('span', {}, label),
				btn,
				statusEl
			]);
		};

		window.setTimeout(() => syncLogs(true), 0);
		poll.add(() => document.hidden ? Promise.resolve() : syncLogs(), POLL_INTERVAL);

		return E('div', { 'class': 'cbi-map' }, [
			E('style', [ STATUS_CSS ]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', _('Connectivity')),
				E('div', { 'class': 'cbi-section-node hg-row hg-conn' }, [
					connItem(_('Baidu'), 'baidu'),
					connItem(_('Google'), 'google')
				])
			]),
			honkgatePanel.el,
			honkPanel.el
		]);
	}
});
