// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require form';
'require rpc';
'require uci';
'require ui';
'require view';

const checkNodes = rpc.declare({
	object: 'honkgate',
	method: 'check_nodes',
	params: [ 'payload' ],
	reject: true
});

const PROTO_LABELS = {
	hysteria2: 'Hysteria2',
	vless: 'VLESS',
	trojan: 'Trojan',
	shadowsocks: 'Shadowsocks',
	tuic: 'TUIC',
	anytls: 'AnyTLS',
	socks5: 'SOCKS5',
	vmess: 'VMess',
	juicity: 'Juicity',
	wireguard: 'WireGuard',
	raw: 'Raw Link / Chain'
};

const SS_METHODS = [
	'2022-blake3-aes-128-gcm',
	'2022-blake3-aes-256-gcm',
	'2022-blake3-chacha20-poly1305',
	'aes-256-gcm',
	'aes-128-gcm',
	'chacha20-ietf-poly1305'
];

const VMESS_CIPHERS = [ 'auto', 'aes-128-gcm' ];
const RESERVED_NAMES = new Set([ 'direct', 'block', 'routing', 'must_rules', 'control_plane_routing', 'main-out', 'auto', 'manual' ]);
const DEFAULT_EXCLUDE_FILTER = '(?i)剩余|到期|官网|流量|重置|过期';

function rpcError(res, fallback) {
	const detail = typeof res?.detail === 'string' ? res.detail.trim() : '';
	return [ res?.message ? _(res.message) : fallback, detail ? _(detail) : '' ].filter(Boolean).join('\n');
}

function byteLength(s) {
	return new TextEncoder().encode(String(s || '')).length;
}

function decodeBase64Utf8(str) {
	let b64 = String(str || '').trim().replace(/-/g, '+').replace(/_/g, '/');
	while (b64.length % 4)
		b64 += '=';
	const bin = atob(b64);
	return new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
}

function safeDecodeComponent(s) {
	try { return decodeURIComponent(String(s || '')); }
	catch (e) { return String(s || ''); }
}

function safeDecodeQuery(s) {
	try { return decodeURIComponent(String(s || '').replace(/\+/g, '%20')); }
	catch (e) { return String(s || ''); }
}

function splitHostPort(hostPort) {
	const s = String(hostPort || '').trim();
	const m = s.startsWith('[') ? s.match(/^\[([^\]]+)\]:(\d+)$/) : s.match(/^(.+):(\d+)$/);
	if (!m) return null;
	const port = +m[2];
	if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
	return { host: m[1], port: String(port) };
}

function parseQuery(qs) {
	const out = {};
	for (const pair of (qs ? qs.split('&') : [])) {
		if (!pair) continue;
		const eq = pair.indexOf('=');
		out[safeDecodeQuery(eq >= 0 ? pair.slice(0, eq) : pair)] = eq >= 0 ? safeDecodeQuery(pair.slice(eq + 1)) : '';
	}
	return out;
}

function applyStreamTransport(node, qVal) {
	let tr = qVal([ 'type', 'network', 'transport' ]).toLowerCase();
	if (tr === 'splithttp') tr = 'xhttp';
	if (!tr || tr === 'tcp' || tr === 'raw') {
		node.transport = 'tcp';
	} else if (tr === 'ws') {
		node.transport = 'ws';
		if (qVal([ 'path' ])) node.ws_path = qVal([ 'path' ]);
		if (qVal([ 'host' ])) node.ws_host = qVal([ 'host' ]);
	} else if (tr === 'grpc') {
		node.transport = 'grpc';
		if (qVal([ 'serviceName', 'service_name' ])) node.grpc_service_name = qVal([ 'serviceName', 'service_name' ]);
	} else if (tr === 'xhttp') {
		node.transport = 'xhttp';
		if (qVal([ 'path' ])) node.xhttp_path = qVal([ 'path' ]);
		if (qVal([ 'host' ])) node.xhttp_host = qVal([ 'host' ]);
		if (qVal([ 'mode' ])) node.xhttp_mode = qVal([ 'mode' ]);
		if (qVal([ 'alpn' ])) node.tls_alpn = qVal([ 'alpn' ]);
	} else {
		throw new Error(_('Unsupported transport: %s').format(tr));
	}
}

function applyTls(node, qVal, keepAlpn) {
	const sni = qVal([ 'sni', 'peer', 'serverName' ]);
	if (sni) node.tls_sni = sni;
	if ([ '1', 'true', 'yes', 'on' ].includes(qVal([ 'allowInsecure', 'allow_insecure', 'insecure' ]).toLowerCase()))
		node.tls_insecure = '1';
	if (keepAlpn) {
		const alpn = qVal([ 'alpn' ]);
		if (alpn) node.tls_alpn = alpn;
	}
}

function parseMbps(raw) {
	const m = String(raw || '').trim().match(/^(\d+(?:\.\d+)?)/);
	if (!m) return '';
	const n = Math.round(parseFloat(m[1]));
	return n > 0 ? String(n) : '';
}

function parsePortHopSpec(raw) {
	const tokens = String(raw || '').split(/[, \t]+/).map(s => s.trim()).filter(Boolean);
	if (!tokens.length) return [];
	const ranges = [];
	for (const tok of tokens) {
		const m = tok.match(/^(\d+)(?:[:-](\d+))?$/);
		if (!m) return null;
		const a = +m[1], b = m[2] != null ? +m[2] : a;
		if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b) return null;
		ranges.push({ a, b, text: a === b ? String(a) : `${a}-${b}` });
	}
	const sorted = ranges.slice().sort((x, y) => x.a - y.a || x.b - y.b);
	for (let i = 1; i < sorted.length; i++) {
		if (sorted[i].a <= sorted[i - 1].b)
			return 'overlap';
	}
	return ranges.map(r => r.text);
}

function parseShareUri(rawLine) {
	const sm = String(rawLine || '').trim().match(/^([a-zA-Z0-9+.-]+):\/\/(.*)$/);
	if (!sm)
		throw new Error(_('Invalid share link format.'));

	const scheme = sm[1].toLowerCase();
	if (scheme === 'http' || scheme === 'https')
		throw new Error(_('HTTP outbound is not supported by honk.'));

	let rest = sm[2];
	const hashIdx = rest.indexOf('#');
	const fragment = hashIdx >= 0 ? safeDecodeComponent(rest.slice(hashIdx + 1)).trim() : '';
	if (hashIdx >= 0) rest = rest.slice(0, hashIdx);

	const qIdx = rest.indexOf('?');
	const query = qIdx >= 0 ? parseQuery(rest.slice(qIdx + 1)) : {};
	if (qIdx >= 0) rest = rest.slice(0, qIdx);

	const qVal = (keys) => keys.map(k => query[k]).find(v => v != null && v !== '') || '';

	if (scheme === 'ss') {
		if (qVal([ 'plugin', 'plugin-opts', 'plugin_opts' ]))
			throw new Error(_('Shadowsocks plugins are not supported in HonkGate form.'));
		const atIdx = rest.lastIndexOf('@');
		let userinfo, hpPart;
		const decodeB64 = (s) => { try { return decodeBase64Utf8(s); } catch (e) { throw new Error(_('Invalid Shadowsocks link.')); } };
		if (atIdx >= 0) {
			const dec = safeDecodeComponent(rest.slice(0, atIdx));
			userinfo = dec.includes(':') ? dec : decodeB64(dec);
			hpPart = rest.slice(atIdx + 1).replace(/\/+$/, '');
		} else {
			const decoded = decodeB64(rest.replace(/\/+$/, ''));
			const dAt = decoded.lastIndexOf('@');
			if (dAt < 0) throw new Error(_('Invalid Shadowsocks link.'));
			userinfo = decoded.slice(0, dAt);
			hpPart = decoded.slice(dAt + 1);
		}
		const colon = userinfo.indexOf(':');
		if (colon <= 0) throw new Error(_('Invalid Shadowsocks credentials.'));
		let method = userinfo.slice(0, colon).toLowerCase();
		if (method === 'chacha20-poly1305')
			method = 'chacha20-ietf-poly1305';
		if (!SS_METHODS.includes(method))
			throw new Error(_('Unsupported Shadowsocks encryption method: %s').format(method));
		const hp = splitHostPort(hpPart);
		if (!hp) throw new Error(_('Invalid Shadowsocks server address.'));
		return {
			enabled: '1',
			type: 'shadowsocks',
			label: fragment || `${hp.host}:${hp.port}`,
			server: hp.host,
			server_port: hp.port,
			method,
			password: userinfo.slice(colon + 1)
		};
	}

	if (scheme === 'vmess') {
		let decoded;
		try {
			decoded = decodeBase64Utf8(rest.replace(/\/+$/, ''));
		} catch (e) {
			throw new Error(_('Invalid VMess link.'));
		}
		const trimmed = decoded.trim();
		if (trimmed.startsWith('{')) {
			let doc;
			try { doc = JSON.parse(trimmed); }
			catch (e) { throw new Error(_('Invalid VMess JSON payload.')); }
			const host = String(doc.add || '').trim();
			const port = Number(doc.port);
			const uuid = String(doc.id || '').trim();
			if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || !uuid)
				throw new Error(_('Invalid VMess server address, port, or UUID.'));
			const node = {
				enabled: '1',
				type: 'vmess',
				label: String(doc.ps || '').trim() || fragment || `${host}:${port}`,
				server: host,
				server_port: String(port),
				uuid,
				vmess_cipher: VMESS_CIPHERS.includes(String(doc.scy || '').toLowerCase()) ? String(doc.scy).toLowerCase() : 'auto',
				tls: String(doc.tls || '').toLowerCase() === 'tls' ? '1' : '0'
			};
			if (doc.sni) node.tls_sni = String(doc.sni);
			if ([ '1', 'true', 'yes', 'on' ].includes(String(doc.allowInsecure ?? doc.insecure ?? doc['skip-cert-verify'] ?? '').toLowerCase()))
				node.tls_insecure = '1';
			let net = String(doc.net || 'tcp').toLowerCase();
			if (net === 'splithttp') net = 'xhttp';
			node.transport = [ 'tcp', 'ws', 'grpc', 'xhttp' ].includes(net) ? net : 'tcp';
			if (node.transport === 'ws') {
				if (doc.path) node.ws_path = String(doc.path);
				if (doc.host) node.ws_host = String(doc.host);
			} else if (node.transport === 'grpc') {
				if (doc.path) node.grpc_service_name = String(doc.path);
			} else if (node.transport === 'xhttp') {
				if (doc.path) node.xhttp_path = String(doc.path);
				if (doc.host) node.xhttp_host = String(doc.host);
				if (doc.mode) node.xhttp_mode = String(doc.mode);
				if (doc.alpn) node.tls_alpn = String(doc.alpn);
			}
			return node;
		}
		// Shadowrocket authority format: cipher:uuid@host:port
		const dAt = trimmed.lastIndexOf('@');
		if (dAt < 0) throw new Error(_('Invalid VMess link.'));
		const cred = trimmed.slice(0, dAt);
		const hp = splitHostPort(trimmed.slice(dAt + 1));
		if (!hp) throw new Error(_('Invalid VMess server address.'));
		const colon = cred.indexOf(':');
		const scy = colon >= 0 ? cred.slice(0, colon).toLowerCase() : 'auto';
		const uuid = colon >= 0 ? cred.slice(colon + 1) : cred;
		if (!uuid) throw new Error(_('Missing VMess UUID.'));
		const node = {
			enabled: '1',
			type: 'vmess',
			label: fragment || qVal([ 'remark' ]) || `${hp.host}:${hp.port}`,
			server: hp.host,
			server_port: hp.port,
			uuid,
			vmess_cipher: VMESS_CIPHERS.includes(qVal([ 'scy', 'encryption' ]).toLowerCase())
				? qVal([ 'scy', 'encryption' ]).toLowerCase()
				: (VMESS_CIPHERS.includes(scy) ? scy : 'auto'),
			tls: [ '1', 'true', 'tls' ].includes(qVal([ 'tls', 'security' ]).toLowerCase()) ? '1' : '0'
		};
		if (qVal([ 'packetEncoding' ]) === 'uot-v2')
			node.packet_encoding = 'uot-v2';
		applyTls(node, qVal, false);
		applyStreamTransport(node, qVal);
		return node;
	}

	const atIdx = rest.lastIndexOf('@');
	if (atIdx < 0 && scheme !== 'socks' && scheme !== 'socks5' && scheme !== 'wireguard' && scheme !== 'wg')
		throw new Error(_('Missing server credentials in link.'));

	const userinfo = atIdx >= 0 ? rest.slice(0, atIdx) : '';
	const hp = splitHostPort((atIdx >= 0 ? rest.slice(atIdx + 1) : rest).replace(/\/+$/, ''));
	if (!hp)
		throw new Error(_('Invalid server address or port.'));

	const makeNode = (type, extra) => Object.assign({
		enabled: '1',
		type,
		label: fragment || qVal([ 'remark' ]) || `${hp.host}:${hp.port}`,
		server: hp.host,
		server_port: hp.port
	}, extra);

	if (scheme === 'hy2' || scheme === 'hysteria2') {
		const password = safeDecodeComponent(userinfo) || qVal([ 'password', 'auth' ]);
		if (!password) throw new Error(_('Missing Hysteria2 password.'));
		const node = makeNode('hysteria2', { password });
		applyTls(node, qVal, false);
		if (qVal([ 'obfs' ]).toLowerCase() === 'salamander' && qVal([ 'obfs-password', 'obfs_password' ])) {
			node.obfs_type = 'salamander';
			node.obfs_password = qVal([ 'obfs-password', 'obfs_password' ]);
		}
		const mport = qVal([ 'mport' ]);
		if (mport) node.server_ports = mport.replace(/:/g, '-');
		const mhop = qVal([ 'mhop' ]).replace(/[sS]$/, '');
		if (/^\d+$/.test(mhop) && +mhop >= 5) node.hop_interval = mhop;
		const up = parseMbps(qVal([ 'upmbps', 'up' ]));
		const down = parseMbps(qVal([ 'downmbps', 'down' ]));
		if (up) node.up_mbps = up;
		if (down) node.down_mbps = down;
		return node;
	}

	if (scheme === 'vless') {
		const uuid = safeDecodeComponent(userinfo);
		if (!uuid) throw new Error(_('Missing VLESS UUID.'));
		const node = makeNode('vless', { uuid });
		if (qVal([ 'flow' ])) node.flow = qVal([ 'flow' ]);
		const pe = qVal([ 'packetEncoding', 'packet_encoding' ]);
		if ([ 'auto', 'none', 'xudp', 'uot-v2' ].includes(pe)) node.packet_encoding = pe;
		applyStreamTransport(node, qVal);
		const sec = qVal([ 'security' ]).toLowerCase();
		const pbk = qVal([ 'pbk', 'publicKey' ]);
		if (sec === 'reality' || pbk) {
			if (!pbk) throw new Error(_('Missing Reality Public Key.'));
			node.security = 'reality';
			node.reality_public_key = pbk;
			if (qVal([ 'sid', 'shortId' ])) node.reality_short_id = qVal([ 'sid', 'shortId' ]);
			if (qVal([ 'spx', 'spiderX' ])) node.reality_spider_x = qVal([ 'spx', 'spiderX' ]);
			applyTls(node, qVal, false);
		} else if (sec === 'none') {
			node.security = 'none';
		} else {
			node.security = 'tls';
			applyTls(node, qVal, false);
		}
		return node;
	}

	if (scheme === 'trojan') {
		const password = safeDecodeComponent(userinfo);
		if (!password) throw new Error(_('Missing Trojan password.'));
		const node = makeNode('trojan', { password });
		applyStreamTransport(node, qVal);
		applyTls(node, qVal, false);
		return node;
	}

	if (scheme === 'tuic') {
		const colon = userinfo.indexOf(':');
		const uuid = safeDecodeComponent(colon >= 0 ? userinfo.slice(0, colon) : userinfo);
		const password = colon >= 0 ? safeDecodeComponent(userinfo.slice(colon + 1)) : '';
		if (!uuid) throw new Error(_('Missing TUIC UUID.'));
		if (!password) throw new Error(_('Missing TUIC password.'));
		const node = makeNode('tuic', { uuid, password });
		if (qVal([ 'congestion_control', 'congestion' ]))
			node.congestion_control = qVal([ 'congestion_control', 'congestion' ]).toLowerCase();
		applyTls(node, qVal, true);
		return node;
	}

	if (scheme === 'anytls') {
		const password = safeDecodeComponent(userinfo);
		if (!password) throw new Error(_('Missing AnyTLS password.'));
		const node = makeNode('anytls', { password });
		applyTls(node, qVal, false);
		const tmo = qVal([ 'idle_session_timeout' ]).replace(/[sS]$/, '');
		const min = qVal([ 'min_idle_session' ]);
		if (/^\d+$/.test(tmo) && +tmo >= 1) node.idle_session_timeout = tmo;
		if (/^\d+$/.test(min) && +min >= 0) node.min_idle_session = min;
		return node;
	}

	if (scheme === 'socks' || scheme === 'socks5') {
		let cred = safeDecodeComponent(userinfo);
		if (cred && !cred.includes(':')) {
			try {
				const decoded = decodeBase64Utf8(userinfo);
				if (decoded.includes(':') && !/[\x00-\x1f\x7f\ufffd]/.test(decoded))
					cred = decoded;
			} catch (e) {}
		}
		const colon = cred.indexOf(':');
		const node = makeNode('socks5', {});
		if (cred) {
			node.username = colon >= 0 ? cred.slice(0, colon) : cred;
			if (colon >= 0) node.password = cred.slice(colon + 1);
			if (byteLength(node.username) > 255 || byteLength(node.password) > 255)
				throw new Error(_('SOCKS5 username and password must each be at most 255 bytes.'));
		}
		return node;
	}

	if (scheme === 'juicity') {
		const colon = userinfo.indexOf(':');
		const uuid = safeDecodeComponent(colon >= 0 ? userinfo.slice(0, colon) : userinfo);
		const password = colon >= 0 ? safeDecodeComponent(userinfo.slice(colon + 1)) : '';
		if (!uuid || !password) throw new Error(_('Missing Juicity UUID or password.'));
		const node = makeNode('juicity', { uuid, password });
		applyTls(node, qVal, false);
		return node;
	}

	if (scheme === 'wireguard' || scheme === 'wg') {
		const wgQuery = Object.fromEntries(Object.entries(query).map(([ k, v ]) => [ k.toLowerCase(), v ]));
		const wgVal = (keys) => keys.map(k => wgQuery[k]).find(v => v != null && v !== '') || '';
		const priv = safeDecodeComponent(userinfo) || wgVal([ 'privatekey', 'private_key', 'private-key', 'pk' ]).replace(/ /g, '+');
		const pub = wgVal([ 'publickey', 'public_key', 'public-key', 'peer_pk', 'peer_public_key' ]).replace(/ /g, '+');
		const addr = wgVal([ 'address', 'local_address', 'local-address' ]) ||
			[ wgVal([ 'selfip' ]), wgVal([ 'selfipv6' ]) ].filter(Boolean).join(',');
		if (!priv || !pub || !addr)
			throw new Error(_('WireGuard link requires private key, public key, and local address.'));
		const node = makeNode('wireguard', {
			wg_private_key: priv,
			wg_public_key: pub,
			wg_address: addr
		});
		const psk = wgVal([ 'presharedkey', 'preshared_key', 'pre_shared_key', 'pre-shared-key', 'psk' ]).replace(/ /g, '+');
		if (psk) node.wg_preshared_key = psk;
		const allowed = wgVal([ 'allowedips', 'allowed_ips', 'allowed-ips' ]);
		if (allowed) node.wg_allowed_ips = allowed;
		let reserved = wgVal([ 'reserved', 'client_id', 'client-id' ]);
		if (reserved) {
			if (!reserved.includes(',')) reserved = reserved.replace(/ /g, '+');
			node.wg_reserved = reserved;
		}
		const mtu = wgVal([ 'mtu' ]);
		if (/^\d+$/.test(mtu)) node.wg_mtu = mtu;
		const ka = wgVal([ 'keepalive', 'keep-alive', 'persistent-keepalive', 'persistent_keepalive' ]);
		if (/^\d+$/.test(ka)) node.wg_keepalive = ka;
		return node;
	}

	throw new Error(_('Unsupported link scheme: %s').format(scheme));
}

function nodeSummary(sec) {
	const t = (sec?.type || '').toLowerCase();
	if (t === 'raw') {
		const raw = String(sec?.raw_link || '').trim();
		const sm = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^?#]+)/);
		if (sm) {
			const at = sm[2].lastIndexOf('@');
			const ep = (at >= 0 ? sm[2].slice(at + 1) : sm[2]).split('/')[0];
			return { endpoint: ep || '—', summary: `raw · ${sm[1].toLowerCase()}` };
		}
		if (raw.includes('->'))
			return { endpoint: raw, summary: 'chain' };
		return { endpoint: '—', summary: 'raw' };
	}

	const endpoint = sec?.server ? `${sec.server}${sec.server_port ? ':' + sec.server_port : ''}` : '—';
	const parts = [];
	if (t === 'vless') {
		parts.push(sec.transport || 'tcp');
		parts.push(sec.security || 'tls');
	} else if (t === 'trojan') {
		parts.push(sec.transport || 'tcp');
		parts.push('tls');
	} else if (t === 'vmess') {
		parts.push(sec.transport || 'tcp');
		parts.push(sec.tls === '1' ? 'tls' : 'none');
	} else if (t === 'hysteria2') {
		if (sec.obfs_type === 'salamander') parts.push('salamander');
		parts.push('tls');
	} else if (t === 'tuic') {
		if (sec.congestion_control) parts.push(sec.congestion_control);
		parts.push('tls');
	} else if (t === 'anytls' || t === 'juicity') {
		parts.push('tls');
	} else if (t === 'socks5' || t === 'socks') {
		parts.push('socks5');
	} else if (t === 'wireguard') {
		parts.push('wireguard');
	} else if (t === 'shadowsocks' && sec.method) {
		parts.push(sec.method);
	}
	return { endpoint, summary: parts.join(' · ') || '—' };
}

function shortUrl(url) {
	const s = String(url || '').trim();
	if (!s) return '—';
	try {
		const u = new URL(s);
		const p = u.pathname && u.pathname !== '/' ? u.pathname : '';
		return u.host + (p.length > 24 ? p.slice(0, 24) + '…' : p);
	} catch (e) {
		return s.length > 40 ? s.slice(0, 40) + '…' : s;
	}
}

return view.extend({
	load() {
		return uci.load('honkgate');
	},

	render() {
		const m = new form.Map('honkgate');

		const uniqueLabel = (base, usedSet) => {
			let candidate = String(base || '').replace(/[\x00-\x1f\x7f]+/g, ' ').trim();
			if (candidate.includes("'") && candidate.includes('"'))
				candidate = candidate.replace(/"/g, "'");
			candidate = candidate || 'Node';
			if (RESERVED_NAMES.has(candidate.toLowerCase()))
				candidate += '-1';
			if (!usedSet.has(candidate)) {
				usedSet.add(candidate);
				return candidate;
			}
			let idx = 2;
			while (usedSet.has(`${candidate}-${idx}`))
				idx++;
			const next = `${candidate}-${idx}`;
			usedSet.add(next);
			return next;
		};

		const importBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'click': () => {
				const errEl = E('p', { 'style': 'color:#dc2626; white-space:pre-wrap; display:none' });
				const ta = E('textarea', {
					'class': 'cbi-input-textarea',
					'rows': 8,
					'placeholder': 'vless://...\nhy2://...\ntrojan://...\nss://...\ntuic://...\nanytls://...\nvmess://...\nwireguard://...\nsocks5://...',
					'style': 'width:100%; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px'
				});
				ui.showModal(_('Import share links'), [
					E('p', {}, _('Paste one or more share links (one per line). Local parsing only; click Save & Apply after importing.')),
					ta,
					errEl,
					E('div', { 'class': 'right' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-positive',
							'click': async () => {
								const lines = String(ta.value || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
								if (!lines.length) {
									errEl.textContent = _('Paste at least one share link.');
									errEl.style.display = '';
									return;
								}
								const parsedNodes = [];
								const errors = [];
								lines.forEach((line, idx) => {
									try { parsedNodes.push(parseShareUri(line)); }
									catch (e) { errors.push(_('Line %d: %s').format(idx + 1, e.message)); }
								});
								if (errors.length) {
									errEl.textContent = errors.join('\n');
									errEl.style.display = '';
									return;
								}
								const usedLabels = new Set(uci.sections('honkgate', 'node').map(sec => String(sec.label || '').trim()).filter(Boolean));
								for (const node of parsedNodes) {
									node.label = uniqueLabel(node.label, usedLabels);
									const sid = uci.add('honkgate', 'node');
									for (const [ k, v ] of Object.entries(node))
										uci.set('honkgate', sid, k, v);
								}
								await uci.save();
								ui.hideModal();
								await m.render();
								ui.addNotification(null, E('p', _('Imported %d node(s). Click Save & Apply to save permanently.').format(parsedNodes.length)), 'info');
							}
						}, _('Import'))
					])
				]);
			}
		}, _('Import share links'));

		// Section 1: Custom proxy nodes
		const s = m.section(form.GridSection, 'node', _('Custom nodes'),
			_('Defaults to the first node (drag to reorder), or switch to another node in the dashboard with persistence. When no custom group {} is written in config.dae, custom nodes form the "manual" selector group and subscriptions form the "auto" Score v2 group under "main-out"; when subscriptions are also enabled, a failed node falls back directly to "auto".'));
		s.anonymous = false;
		s.addremove = true;
		s.sortable = true;
		s.cloneable = true;
		s.nodescriptions = true;
		s.sectiontitle = (section_id) => uci.get('honkgate', section_id, 'label') || section_id;
		s.modaltitle = (section_id) => {
			const lbl = uci.get('honkgate', section_id, 'label') || section_id;
			return lbl ? _('Edit node: %s').format(lbl) : _('Node configuration');
		};

		const origRenderContents = s.renderContents;
		s.renderContents = function(cfgsections, nodes) {
			const sectionEl = origRenderContents.call(this, cfgsections, nodes);
			importBtn.disabled = !!this.map?.readonly;
			sectionEl.querySelector('.cbi-section-create')?.append(' ', importBtn);
			return sectionEl;
		};

		const addOpt = (sec, cls, name, title, cfg, desc) => {
			const opt = desc ? sec.option(cls, name, title, desc) : sec.option(cls, name, title);
			for (const k of [ 'modalonly', 'editable', 'rmempty', 'optional', 'retain', 'default', 'datatype', 'placeholder', 'password', 'ucioption', 'rows', 'monospace', 'forcewrite', 'load', 'write', 'remove', 'textvalue', 'validate' ]) {
				if (cfg?.[k] !== undefined) opt[k] = cfg[k];
			}
			for (const item of cfg?.values || [])
				Array.isArray(item) ? opt.value(item[0], item[1]) : opt.value(item);
			for (const d of cfg?.depends || [])
				Array.isArray(d) ? opt.depends(d[0], d[1]) : opt.depends(d);
			return opt;
		};
		const modal = (name, title, cfg, desc) => addOpt(s, cfg?.cls || form.Value, name, title, Object.assign({ modalonly: true }, cfg), desc);
		const maxBytes255 = (sid, v) => (!sid || byteLength(v) <= 255) ? true : _('Must be at most 255 bytes.');
		const secMin = (min, msg) => (sid, v) => {
			if (!sid || !String(v || '').trim()) return true;
			const m = String(v).trim().match(/^(\d+)[sS]?$/);
			return (m && +m[1] >= min) ? true : msg;
		};

		modal('label', _('Name'), {
			rmempty: false, placeholder: _('My Node'), forcewrite: true,
			load: (sid) => uci.get('honkgate', sid, 'label') || sid,
			write: (sid, v) => { if (uci.get('honkgate', sid, 'label') !== v) uci.set('honkgate', sid, 'label', v); },
			validate: (sid, value) => {
				if (!sid) return true;
				const v = String(value || '').trim();
				if (!v) return _('Node name is required.');
				if (v.includes("'") && v.includes('"'))
					return _('Name cannot contain both single and double quotes.');
				if (RESERVED_NAMES.has(v.toLowerCase()))
					return _('Reserved name cannot be used: %s').format(v);
				for (const other of uci.sections('honkgate', 'node')) {
					if (other['.name'] !== sid && String(other.label || '').trim() === v)
						return _('Duplicate proxy node name: %s').format(v);
				}
				return true;
			}
		});

		addOpt(s, form.ListValue, 'type', _('Protocol'), {
			rmempty: false, default: 'vless', values: Object.entries(PROTO_LABELS),
			textvalue: (sid) => {
				const t = (uci.get('honkgate', sid, 'type') || '').toLowerCase();
				return PROTO_LABELS[t] || t || '—';
			}
		});
		addOpt(s, form.DummyValue, '_endpoint', _('Server & port'), {
			modalonly: false, textvalue: (sid) => nodeSummary(uci.get('honkgate', sid)).endpoint
		});
		addOpt(s, form.DummyValue, '_summary', _('Transport / Security'), {
			modalonly: false, textvalue: (sid) => nodeSummary(uci.get('honkgate', sid)).summary
		});
		addOpt(s, form.Flag, 'enabled', _('Enable'), { modalonly: false, default: '1', rmempty: false, editable: true });

		const nonRaw = /^(hysteria2|vless|trojan|shadowsocks|tuic|anytls|socks5|vmess|juicity|wireguard)$/;
		const streamProto = /^(vless|trojan|vmess)$/;
		const vlessReality = [{ type: 'vless', security: 'reality' }];
		const tlsDeps = [
			[ 'type', /^(hysteria2|trojan|tuic|anytls|juicity)$/ ],
			{ type: 'vless', security: 'tls' },
			{ type: 'vmess', tls: '1' }
		];

		modal('server', _('Server address'), { rmempty: false, datatype: 'host', depends: [[ 'type', nonRaw ]] });
		modal('server_port', _('Server port'), { rmempty: false, default: '443', datatype: 'range(1,65535)', placeholder: '443', depends: [[ 'type', nonRaw ]] });
		modal('uuid', _('UUID'), {
			rmempty: false, depends: [[ 'type', /^(vless|tuic|vmess|juicity)$/ ]],
			validate: (sid, v) => !sid || /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$/i.test(String(v || '').trim()) || _('Enter a valid UUID.')
		});
		modal('method', _('Encryption method'), { cls: form.ListValue, rmempty: false, default: '2022-blake3-aes-128-gcm', values: SS_METHODS, depends: [[ 'type', 'shadowsocks' ]] });
		modal('vmess_cipher', _('Cipher'), { cls: form.ListValue, default: 'auto', values: VMESS_CIPHERS, depends: [[ 'type', 'vmess' ]] });
		modal('username', _('Username'), { optional: true, depends: [[ 'type', 'socks5' ]], validate: maxBytes255 });
		modal('password', _('Password'), { password: true, ucioption: 'password', rmempty: false, retain: true, depends: [[ 'type', /^(hysteria2|trojan|shadowsocks|tuic|anytls|juicity)$/ ]] });
		modal('password_opt', _('Password'), { password: true, ucioption: 'password', optional: true, retain: true, depends: [[ 'type', 'socks5' ]], validate: maxBytes255 });

		// VLESS / VMess options
		modal('flow', _('Flow'), {
			cls: form.ListValue, default: '',
			values: [[ '', _('None') ], [ 'xtls-rprx-vision', 'xtls-rprx-vision' ], [ 'xtls-rprx-vision-udp443', 'xtls-rprx-vision-udp443' ]],
			depends: [{ type: 'vless', transport: 'tcp', security: 'tls' }, { type: 'vless', transport: 'tcp', security: 'reality' }]
		});
		modal('packet_encoding', _('Packet encoding'), {
			cls: form.ListValue, default: '', retain: true,
			values: [[ '', _('Default') ], [ 'auto', 'auto' ], [ 'none', 'none' ], [ 'xudp', 'xudp' ], [ 'uot-v2', 'uot-v2' ]],
			depends: [[ 'type', 'vless' ]]
		});
		modal('vmess_packet_encoding', _('Packet encoding'), {
			cls: form.ListValue, default: '', ucioption: 'packet_encoding', retain: true,
			values: [[ '', _('Default (none)') ], [ 'uot-v2', 'uot-v2' ]],
			depends: [[ 'type', 'vmess' ]]
		});

		// Hysteria2 / TUIC / AnyTLS options
		modal('up_mbps', _('Upload bandwidth (Mbps)'), { datatype: 'uinteger', placeholder: '80', optional: true, depends: [[ 'type', 'hysteria2' ]] });
		modal('down_mbps', _('Download bandwidth (Mbps)'), { datatype: 'uinteger', placeholder: '80', optional: true, depends: [[ 'type', 'hysteria2' ]] });
		modal('server_ports', _('Port hopping'), {
			placeholder: '20000-50000', optional: true, depends: [[ 'type', 'hysteria2' ]],
			validate: (sid, value) => {
				if (!sid || !String(value || '').trim()) return true;
				const parsed = parsePortHopSpec(value);
				return parsed === 'overlap' ? _('Port hopping ranges must not overlap or repeat ports.')
					: (parsed ? true : _('Enter ports or ranges (1-65535) separated by ASCII commas (,).'));
			}
		}, _('Optional UDP port range(s) for port hopping, e.g. 20000-50000 (comma-separated).'));
		modal('hop_interval', _('Hop interval (seconds)'), {
			placeholder: '30', optional: true, depends: [{ type: 'hysteria2', server_ports: /.+/ }],
			validate: secMin(5, _('Enter a duration of at least 5 seconds.'))
		}, _('Pure integer seconds (minimum 5, compiled to mhop=).'));
		modal('obfs_type', _('Obfuscation'), { cls: form.ListValue, default: '', values: [[ '', _('None') ], [ 'salamander', 'Salamander' ]], depends: [[ 'type', 'hysteria2' ]] });
		modal('obfs_password', _('Obfuscation password'), { password: true, rmempty: false, depends: [{ type: 'hysteria2', obfs_type: 'salamander' }] });
		modal('congestion_control', _('Congestion control'), { cls: form.ListValue, default: 'bbr', rmempty: false, values: [ 'bbr', 'cubic', 'new_reno' ], depends: [[ 'type', 'tuic' ]] });
		modal('idle_session_timeout', _('Idle session timeout (seconds)'), {
			placeholder: '30', optional: true, depends: [[ 'type', 'anytls' ]],
			validate: secMin(1, _('Enter a positive number of seconds.'))
		});
		modal('min_idle_session', _('Min idle sessions'), { datatype: 'uinteger', placeholder: '0', optional: true, depends: [[ 'type', 'anytls' ]] });

		// WireGuard options
		for (const [ name, title, cfg, desc ] of [
			[ 'wg_private_key', _('Private key'), { password: true, rmempty: false } ],
			[ 'wg_public_key', _('Peer public key'), { rmempty: false } ],
			[ 'wg_address', _('Local address(es)'), { rmempty: false, placeholder: '10.0.0.2/32' }, _('Comma-separated tunnel IPv4/IPv6 CIDR, e.g. 10.0.0.2/32, fd00::2/128.') ],
			[ 'wg_preshared_key', _('Pre-shared key'), { password: true, optional: true } ],
			[ 'wg_allowed_ips', _('Allowed IPs'), { optional: true, placeholder: '0.0.0.0/0, ::/0' } ],
			[ 'wg_reserved', _('Reserved bytes'), { optional: true }, _('Optional 3-byte client ID (e.g. 1,2,3 or base64).') ],
			[ 'wg_mtu', _('MTU'), { datatype: 'range(576,65472)', placeholder: '1420', optional: true } ],
			[ 'wg_keepalive', _('Persistent keepalive (seconds)'), { datatype: 'range(0,65535)', placeholder: '25', optional: true } ]
		]) {
			modal(name, title, Object.assign({ depends: [[ 'type', 'wireguard' ]] }, cfg), desc);
		}

		// Stream transport options (VLESS / Trojan / VMess)
		modal('transport', _('Transport'), {
			cls: form.ListValue, default: 'tcp',
			values: [[ 'tcp', 'TCP' ], [ 'ws', 'WebSocket' ], [ 'grpc', 'gRPC' ], [ 'xhttp', 'XHTTP' ]],
			depends: [[ 'type', streamProto ]]
		});
		for (const [ name, title, tr, cfg ] of [
			[ 'ws_path', _('WebSocket path'), 'ws', { placeholder: '/', optional: true } ],
			[ 'ws_host', _('WebSocket Host header'), 'ws', { optional: true } ],
			[ 'grpc_service_name', _('gRPC service name'), 'grpc', { optional: true } ],
			[ 'xhttp_path', _('XHTTP path'), 'xhttp', { placeholder: '/', optional: true } ],
			[ 'xhttp_host', _('XHTTP Host'), 'xhttp', { optional: true } ],
			[ 'xhttp_mode', _('XHTTP mode'), 'xhttp', { cls: form.ListValue, default: 'auto', values: [ 'auto', 'packet-up', 'stream-up', 'stream-one' ] } ]
		]) {
			modal(name, title, Object.assign({ depends: [{ type: streamProto, transport: tr }] }, cfg));
		}

		// TLS / Reality options
		modal('security', _('Transport security'), { cls: form.ListValue, default: 'tls', values: [[ 'none', _('None') ], [ 'tls', 'TLS' ], [ 'reality', 'Reality' ]], depends: [[ 'type', 'vless' ]] });
		modal('tls', _('Enable TLS'), { cls: form.Flag, default: '1', rmempty: false, depends: [[ 'type', 'vmess' ]] });
		modal('tls_sni', _('TLS SNI (servername)'), { optional: true, depends: [ ...tlsDeps, ...vlessReality ] });
		modal('tls_insecure', _('Allow insecure TLS'), { cls: form.Flag, default: '0', depends: tlsDeps });
		modal('tls_alpn', _('ALPN'), {
			optional: true,
			depends: [[ 'type', 'tuic' ], { type: 'vless', transport: 'xhttp' }, { type: 'trojan', transport: 'xhttp' }, { type: 'vmess', transport: 'xhttp', tls: '1' }]
		}, _('Comma-separated ALPN list, e.g. h3 (TUIC) or h2 (XHTTP).'));
		modal('reality_public_key', _('Reality Public Key'), { rmempty: false, depends: vlessReality });
		modal('reality_short_id', _('Reality Short ID'), {
			optional: true, depends: vlessReality,
			validate: (sid, value) => {
				if (!sid || !String(value || '').trim()) return true;
				const v = String(value).trim();
				return (/^[0-9a-fA-F]{2,16}$/.test(v) && v.length % 2 === 0)
					? true : _('Enter even-length hex characters (2-16 chars).');
			}
		});
		modal('reality_spider_x', _('Reality SpiderX'), { optional: true, placeholder: '/', depends: vlessReality });

		// Raw honk node share link or proxy chain
		modal('raw_link', _('Raw share link / proxy chain'), {
			cls: form.TextValue, rmempty: false, rows: 4, monospace: true, depends: [[ 'type', 'raw' ]],
			validate: function(sid, value) {
				if (!sid || this.section.formvalue(sid, 'type') !== 'raw') return true;
				const lines = String(value || '').split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#'));
				if (!lines.length) return true;
				if (lines.length > 1) return _('Raw node must be a single line.');
				const line = lines[0];
				const sm = line.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
				if (sm) {
					const sch = sm[1].toLowerCase();
					if (sch === 'http' || sch === 'https')
						return _('HTTP outbound is not supported by honk.');
					if (line.includes('->'))
						return _('Share link cannot contain literal "->".');
					return true;
				}
				if (line.includes('->')) {
					const hops = line.split('->').map(h => h.trim()).filter(Boolean);
					if (hops.length < 2 || hops.length > 4)
						return _('Proxy chain must contain between 2 and 4 hops.');
					return true;
				}
				return _('Enter a valid share link (scheme://...) or proxy chain (node_a -> node_b).');
			}
		}, _('Paste a single honk share link (e.g. vless://..., wireguard://...) OR a 2–4 hop proxy chain referencing manual node names (e.g. entry_node -> exit_node).'));

		// Section 2: Subscriptions (honk subscription {})
		const sub = m.section(form.GridSection, 'subscription', _('Subscriptions'),
			_('Compiled into honk subscription {} entries (cached in /etc/honkgate/data/state/honk.db). Include/exclude Rust regex filters only apply when no custom group {} is written in config.dae (they compile into the synthesized auto group; otherwise define filter: inside your own group {}).'));
		sub.anonymous = false;
		sub.addremove = true;
		sub.sortable = true;
		sub.cloneable = true;
		sub.nodescriptions = true;
		sub.sectiontitle = (section_id) => uci.get('honkgate', section_id, 'name') || section_id;
		sub.modaltitle = (section_id) => {
			const nm = uci.get('honkgate', section_id, 'name') || section_id;
			return nm ? _('Edit subscription: %s').format(nm) : _('Subscription configuration');
		};
		const origSubAdd = sub.handleAdd, newSubIds = new Set();
		sub.handleAdd = function(ev, name) {
			if (name && !uci.get('honkgate', name)) newSubIds.add(name);
			return origSubAdd.call(this, ev, name);
		};

		addOpt(sub, form.Value, 'name', _('Name'), {
			modalonly: true, rmempty: false, placeholder: 'airport', forcewrite: true,
			load: (sid) => uci.get('honkgate', sid, 'name') || sid,
			write: (sid, v) => { if (uci.get('honkgate', sid, 'name') !== v) uci.set('honkgate', sid, 'name', v); },
			validate: (sid, value) => {
				if (!sid) return true;
				const v = String(value || '').trim();
				if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(v))
					return _('Name must start with a letter/digit and contain only letters, digits, "_" or "-".');
				if (RESERVED_NAMES.has(v.toLowerCase()))
					return _('Reserved name cannot be used: %s').format(v);
				for (const other of uci.sections('honkgate', 'subscription')) {
					if (other['.name'] !== sid && String(other.name || '').trim() === v)
						return _('Duplicate subscription name: %s').format(v);
				}
				return true;
			}
		}, _('Subscription tag used in subtag(...) filters (letters, digits, "_" and "-").'));

		addOpt(sub, form.Value, 'url', _('Subscription URL'), {
			rmempty: false, placeholder: 'https://example.net/subscription',
			textvalue: (sid) => shortUrl(uci.get('honkgate', sid, 'url')),
			validate: (sid, value) => (!sid || /^https?:\/\/\S+$/i.test(String(value || '').trim()))
				? true : _('Enter a valid HTTP(S) subscription URL.')
		});

		addOpt(sub, form.Value, 'interval', _('Update interval (seconds)'), {
			default: '86400', datatype: 'uinteger', placeholder: '86400', rmempty: false,
			textvalue: (sid) => `${uci.get('honkgate', sid, 'interval') || '86400'}s`,
			validate: (sid, value) => {
				if (!sid) return true;
				const n = Number(String(value || '').trim());
				return (Number.isInteger(n) && n >= 60) ? true : _('Update interval must be at least 60 seconds.');
			}
		});

		addOpt(sub, form.ListValue, 'proxy', _('Pull via'), {
			default: 'direct', rmempty: false,
			load: function(sid) {
				this.keylist = [];
				this.vallist = [];
				this.value('direct', 'direct');
				this.value('routing', 'routing');
				for (const n of uci.sections('honkgate', 'node')) {
					const lbl = String(n.label || '').trim();
					if (lbl && n.enabled !== '0')
						this.value(lbl, lbl);
				}
				const cur = uci.get('honkgate', sid, 'proxy');
				if (cur && cur !== 'direct' && cur !== 'routing' && !this.keylist.includes(cur))
					this.value(cur, cur);
				return form.ListValue.prototype.load.call(this, sid);
			}
		}, _('direct, routing, or an enabled manual node (HonkGate automatically synthesizes a hidden pull group for manual nodes).'));

		addOpt(sub, form.Flag, 'enabled', _('Enable'), { modalonly: false, default: '1', rmempty: false, editable: true });
		addOpt(sub, form.Value, 'ua', _('User-Agent'), { modalonly: true, optional: true, placeholder: 'clash.meta' },
			_('Optional HTTP User-Agent header when fetching this subscription (leave empty for honk default).'));
		addOpt(sub, form.Flag, 'cache', _('Cache subscription body'), { modalonly: true, default: '1', rmempty: false },
			_('Store subscription body in state DB for offline startup recovery.'));
		addOpt(sub, form.Value, 'exclude_filter', _('Exclude filter (Rust regex)'), {
			modalonly: true, optional: true, placeholder: DEFAULT_EXCLUDE_FILTER, forcewrite: true,
			load: (sid) => uci.get('honkgate', sid, 'exclude_filter') ?? (newSubIds.has(sid) ? DEFAULT_EXCLUDE_FILTER : ''),
			write: (sid, v) => { newSubIds.delete(sid); if (uci.get('honkgate', sid, 'exclude_filter') !== v) uci.set('honkgate', sid, 'exclude_filter', v); },
			remove: (sid) => { newSubIds.delete(sid); uci.unset('honkgate', sid, 'exclude_filter'); }
		}, _('Optional Rust regular expression to exclude matching nodes (compiled into !name(regex: ...)).'));
		addOpt(sub, form.Value, 'filter', _('Include filter (Rust regex)'), { modalonly: true, optional: true },
			_('Optional Rust regular expression to keep only matching nodes (compiled into name(regex: ...)).'));

		const validateAllSources = async () => {
			const nodes = uci.sections('honkgate', 'node');
			const subs = uci.sections('honkgate', 'subscription');
			const serviceEnabled = uci.get('honkgate', 'config', 'enabled') === '1';

			const enabledNodeNames = new Set();
			for (const n of nodes) {
				if (n.enabled === '0') continue;
				const lbl = String(n.label || '').trim();
				if (!lbl) throw new Error(_('Node name is required.'));
				if (enabledNodeNames.has(lbl)) throw new Error(_('Duplicate proxy node name: %s').format(lbl));
				enabledNodeNames.add(lbl);
			}
			const enabledSubNames = new Set();
			for (const sb of subs) {
				if (sb.enabled === '0') continue;
				const nm = String(sb.name || '').trim();
				if (enabledSubNames.has(nm)) throw new Error(_('Duplicate subscription name: %s').format(nm));
				enabledSubNames.add(nm);
			}

			const hasEnabled = (enabledNodeNames.size + enabledSubNames.size) > 0;
			if (!hasEnabled && serviceEnabled)
				throw new Error(_('No enabled proxy nodes or subscriptions. Enable at least one on the Node management page.'));

			if (hasEnabled) {
				const res = await checkNodes(JSON.stringify({
					listen_interfaces: uci.get('honkgate', 'config', 'listen_interfaces') || [],
					wan_interface: uci.get('honkgate', 'config', 'wan_interface') ?? 'auto',
					dial_mode: uci.get('honkgate', 'config', 'dial_mode') || 'domain++',
					panel_enabled: uci.get('honkgate', 'config', 'panel_enabled') || '0',
					panel_port: uci.get('honkgate', 'config', 'panel_port') || '9090',
					panel_secret: uci.get('honkgate', 'config', 'panel_secret') || '',
					log_level: uci.get('honkgate', 'config', 'log_level') || 'info',
					nodes,
					subscriptions: subs
				}));
				if (!res?.ok)
					throw new Error(rpcError(res, _('Node validation failed.')));
			}
		};

		this.handleSave = () => m.save(validateAllSources);

		return m.render();
	}
});
