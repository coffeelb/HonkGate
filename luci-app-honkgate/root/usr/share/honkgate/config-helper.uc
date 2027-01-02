#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const DEFAULT_DATA_DIR = '/etc/honkgate/data';
const DEFAULT_UI_URL = 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip';
const DEFAULT_BOOTSTRAP_DNS = '223.5.5.5:53';
const DEFAULT_TCP_CHECK_URL = 'https://www.gstatic.com/generate_204';
const DEFAULT_CHECK_INTERVAL = '300s';
const MAX_TOP_LEVEL_GROUPS = 250;

const MANAGED_GLOBAL_ERRORS = {
	lan_interface: 'global.lan_interface is managed on the Proxy settings page. Remove it from global {} in config.dae.',
	wan_interface: 'global.wan_interface is managed on the Proxy settings page. Remove it from global {} in config.dae.',
	dial_mode: 'global.dial_mode is managed on the Proxy settings page. Remove it from global {} in config.dae.',
	log_level: 'global.log_level is managed on the Status & logs page. Remove it from global {} in config.dae.',
	data_dir: 'global.data_dir is managed automatically by HonkGate. Remove it from global {} in config.dae.',
	log_file: 'global.log_file is managed automatically by HonkGate. Remove it from global {} in config.dae.',
	store_subscribe: 'global.store_subscribe is managed automatically by HonkGate. Remove it from global {} in config.dae.'
};

const RESERVED_NAMES = [
	'direct', 'block', 'routing', 'must_rules', 'control_plane_routing',
	'main-out', 'auto', 'manual'
];

const SUPPORTED_RAW_SCHEMES = [
	'hysteria2', 'hysteria', 'hy2', 'vless', 'trojan', 'ss', 'tuic', 'anytls',
	'socks5', 'socks4', 'socks4a', 'vmess', 'juicity', 'wireguard', 'wg'
];

const SS_METHODS = {
	'aes-128-gcm': 0, 'aes-256-gcm': 0, 'chacha20-ietf-poly1305': 0, 'chacha20-poly1305': 0,
	'2022-blake3-aes-128-gcm': 16, '2022-blake3-aes-256-gcm': 32, '2022-blake3-chacha20-poly1305': 32
};

function fail(msg) {
	warn(msg + '\n');
	exit(1);
}

function splitLines(text) {
	const lines = split(text, '\n');
	if (length(lines) && lines[length(lines) - 1] == '')
		pop(lines);
	return lines;
}

function nonEmpty(v) {
	return type(v) == 'string' ? length(trim(v)) > 0 : (v != null && v != '');
}

function splitTokens(val) {
	if (type(val) == 'array')
		val = join(' ', val);
	if (type(val) != 'string')
		return [];
	return filter(split(val, /[, \t\r\n]+/), item => item != '');
}

function unique(arr) {
	const seen = {};
	const out = [];
	for (let item in arr) {
		if (!seen[item]) {
			seen[item] = true;
			push(out, item);
		}
	}
	return out;
}

function quoteDae(s, fieldLabel) {
	const str = '' + (s ?? '');
	if (index(str, '\n') >= 0 || index(str, '\r') >= 0 || index(str, chr(0)) >= 0)
		fail((fieldLabel || 'Value') + ': newlines or NUL bytes are not allowed.');
	if (match(str, /(^|[^\\])(\\\\)*\\$/))
		fail((fieldLabel || 'Value') + ': cannot end with a trailing backslash.');
	if (index(str, "'") < 0)
		return "'" + str + "'";
	if (index(str, '"') < 0)
		return '"' + str + '"';
	fail((fieldLabel || 'Value') + ': cannot contain both single and double quotes.');
}

function formatDaeIdent(s, fieldLabel) {
	return match('' + (s ?? ''), /^[a-zA-Z0-9_.-]+$/) ? '' + s : quoteDae(s, fieldLabel);
}

function percentEncode(s) {
	const str = '' + (s ?? '');
	let out = '';
	const hex = '0123456789ABCDEF';
	for (let i = 0; i < length(str); i++) {
		const b = ord(str, i);
		if ((b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) ||
		    (b >= 0x30 && b <= 0x39) || b == 0x2d || b == 0x2e || b == 0x5f || b == 0x7e) {
			out += substr(str, i, 1);
		} else {
			out += '%' + substr(hex, (b >> 4) & 0x0f, 1) + substr(hex, b & 0x0f, 1);
		}
	}
	return out;
}

function b64UrlNoPad(s) {
	let enc = b64enc('' + s);
	enc = replace(enc, /\+/g, '-');
	enc = replace(enc, /\//g, '_');
	enc = replace(enc, /=+$/, '');
	return enc;
}

function parseIp4Cidr(s) {
	if (type(s) != 'string')
		return null;
	const m = match(s, /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})(\/(0|[1-9][0-9]?))?$/);
	if (!m)
		return null;
	for (let i = 1; i <= 4; i++) {
		if (int(m[i]) > 255)
			return null;
	}
	if (m[6] != null && int(m[6]) > 32)
		return null;
	return m[5] ? s : s + '/32';
}

function parseIp6Cidr(s) {
	if (type(s) != 'string' || index(s, ':') < 0)
		return null;
	const parts = split(s, '/');
	if (length(parts) > 2)
		return null;
	const addr = parts[0];
	const pref = parts[1];
	if (pref != null && (!match(pref, /^[0-9]{1,3}$/) || int(pref) > 128))
		return null;
	if (!match(addr, /^[0-9a-fA-F:]+$/) || index(addr, ':::') >= 0)
		return null;
	const halves = split(addr, '::');
	if (length(halves) > 2)
		return null;
	let groups = 0;
	for (let h in halves) {
		if (!length(h))
			continue;
		for (let g in split(h, ':')) {
			if (!match(g, /^[0-9a-fA-F]{1,4}$/))
				return null;
			groups++;
		}
	}
	if ((length(halves) == 1 && groups != 8) || (length(halves) == 2 && groups >= 8))
		return null;
	return lc(pref != null ? addr + '/' + pref : addr + '/128');
}

function formatIpArg(cidr) {
	return index(cidr, ':') >= 0 ? "'" + cidr + "'" : cidr;
}

function parsePortRange(tok) {
	const m = match(tok, /^([0-9]+)([:-]([0-9]+))?$/);
	if (!m)
		return null;
	const a = int(m[1]), b = (m[3] != null && m[3] != '') ? int(m[3]) : a;
	if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b)
		return null;
	return { a, b, text: a != b ? sprintf('%d-%d', a, b) : sprintf('%d', a) };
}

function parseUuid(val, label) {
	const u = trim('' + (val ?? ''));
	if (!length(u))
		fail((label || 'Node') + ': UUID is required.');
	if (!match(u, /^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32})$/))
		fail((label || 'Node') + ': invalid UUID format.');
	return u;
}

function parseSeconds(val, minVal, label, field) {
	const raw = trim('' + (val ?? ''));
	if (!length(raw))
		return null;
	const m = match(raw, /^([0-9]+)[sS]?$/);
	if (!m)
		fail((label || 'Node') + ': invalid ' + field + ' "' + raw + '".');
	const n = int(m[1]);
	if (n < minVal)
		fail((label || 'Node') + ': ' + field + ' must be at least ' + minVal + 's.');
	return n;
}

function parseUIntOpt(val, minVal, maxVal, label, field) {
	const raw = trim('' + (val ?? ''));
	if (!length(raw)) return null;
	const n = match(raw, /^[0-9]+$/) ? int(raw) : -1;
	if (n < minVal || n > maxVal)
		fail((label || 'Node') + ': ' + field + ' must be an integer between ' + minVal + ' and ' + maxVal + '.');
	return n;
}

function authorityHost(val, label) {
	const s = trim('' + (val ?? ''));
	if (!length(s))
		fail((label || 'Node') + ': server address is required.');
	if (index(s, ':') >= 0) {
		const bare = replace(s, /^\[|\]$/g, '');
		if (index(bare, '/') >= 0 || parseIp6Cidr(bare) == null)
			fail((label || 'Node') + ': invalid IPv6 server address "' + s + '".');
		return '[' + bare + ']';
	}
	if (match(s, /[\/?#@\\\[\] \t\r\n]/))
		fail((label || 'Node') + ': invalid server address "' + s + '".');
	return s;
}

function parseNodePort(val, label) {
	const raw = trim('' + (val ?? ''));
	if (!match(raw, /^[0-9]+$/))
		fail((label || 'Node') + ': server port must be between 1 and 65535.');
	const p = int(raw);
	if (p < 1 || p > 65535)
		fail((label || 'Node') + ': server port must be between 1 and 65535.');
	return p;
}

function queryPush(params, key, val) {
	if (val == null || val == '')
		return;
	push(params, key + '=' + percentEncode('' + val));
}

function appendStreamTransport(params, node, label, allowXhttpAlpn) {
	const tr = lc(trim('' + (node.transport ?? 'tcp'))) || 'tcp';
	if (tr == 'tcp')
		return;
	if (tr == 'ws') {
		queryPush(params, 'type', 'ws');
		queryPush(params, 'path', nonEmpty(node.ws_path) ? trim('' + node.ws_path) : '/');
		if (nonEmpty(node.ws_host))
			queryPush(params, 'host', trim('' + node.ws_host));
		return;
	}
	if (tr == 'grpc') {
		queryPush(params, 'type', 'grpc');
		if (nonEmpty(node.grpc_service_name))
			queryPush(params, 'serviceName', trim('' + node.grpc_service_name));
		return;
	}
	if (tr == 'xhttp' || tr == 'splithttp') {
		queryPush(params, 'type', 'xhttp');
		queryPush(params, 'path', nonEmpty(node.xhttp_path) ? trim('' + node.xhttp_path) : '/');
		if (nonEmpty(node.xhttp_host))
			queryPush(params, 'host', trim('' + node.xhttp_host));
		const mode = lc(trim('' + (node.xhttp_mode ?? '')));
		if (length(mode)) {
			if (index([ 'auto', 'packet-up', 'stream-up', 'stream-one' ], mode) < 0)
				fail(label + ': unsupported xhttp mode "' + mode + '".');
			queryPush(params, 'mode', mode);
		}
		if (allowXhttpAlpn && nonEmpty(node.tls_alpn)) {
			const alpn = splitTokens(node.tls_alpn);
			if (length(alpn))
				queryPush(params, 'alpn', join(',', alpn));
		}
		return;
	}
	fail(label + ': unsupported transport "' + tr + '" (honk supports tcp, ws, grpc, xhttp).');
}

function compileRawNode(label, rawText) {
	const text = replace(replace('' + (rawText ?? ''), /^\xef\xbb\xbf/, ''), /\r\n/g, '\n');
	const lines = filter(map(splitLines(text), l => trim(l)), l => length(l) > 0 && substr(l, 0, 1) != '#');
	if (!length(lines))
		fail(label + ': raw share link or proxy chain is required.');
	if (length(lines) > 1)
		fail(label + ': raw node must be a single share link or proxy chain line.');

	const expr = lines[0];
	// Check if it's a share link (contains ://)
	const sm = match(expr, /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
	if (sm) {
		const scheme = lc(sm[1]);
		if (scheme == 'http' || scheme == 'https')
			fail(label + ': HTTP/HTTPS outbound is not supported by honk.');
		if (index(SUPPORTED_RAW_SCHEMES, scheme) < 0)
			fail(label + ': unsupported share-link scheme "' + scheme + '".');
		if (index(expr, '->') >= 0)
			fail(label + ': share link cannot contain literal "->" (encode ">" as %3E).');
		if (scheme == 'wireguard' || scheme == 'wg') {
			const hp = split(replace(split(substr(expr, length(sm[0])), /[?#]/)[0] ?? '', /^.*@/, ''), '/')[0] ?? '';
			const pm = match(hp, /^(\[[^\]]+\]|[^:]+):([1-9][0-9]*)$/);
			if (!pm || int(pm[2]) > 65535)
				fail(label + ': WireGuard share link requires an explicit non-zero port.');
		}
		return { name: label, kind: 'link', link: expr };
	}

	// Otherwise must be a proxy chain: hop1 -> hop2 [-> hop3 [-> hop4]]
	if (index(expr, '->') < 0)
		fail(label + ': raw node must be a valid share link (scheme://...) or proxy chain (node_a -> node_b).');
	const rawHops = map(split(expr, '->'), h => trim(h));
	if (length(rawHops) < 2 || length(rawHops) > 4)
		fail(label + ': proxy chain must contain between 2 and 4 hops.');
	const hops = [];
	for (let h in rawHops) {
		const bare = replace(h, /^['"]|['"]$/g, '');
		if (!length(bare))
			fail(label + ': proxy chain contains an empty hop.');
		quoteDae(bare, label);
		push(hops, bare);
	}
	return { name: label, kind: 'chain', chain: join(' -> ', map(hops, h => formatDaeIdent(h, label))), hops };
}

function appendTlsParams(params, node) {
	if (nonEmpty(node.tls_sni))
		queryPush(params, 'sni', trim('' + node.tls_sni));
	queryPush(params, 'allowInsecure', node.tls_insecure == '1' ? 'true' : 'false');
}

function requirePassword(node, label) {
	if (!nonEmpty(node.password))
		fail(label + ': password is required.');
	return '' + node.password;
}

function compileNode(node) {
	if (type(node) != 'object')
		fail('Invalid proxy node definition.');
	const label = trim('' + (node.label ?? ''));
	if (!length(label))
		fail('Node name is required.');
	if (index(RESERVED_NAMES, lc(label)) >= 0)
		fail(label + ': reserved name cannot be used for a proxy node.');
	quoteDae(label, label);

	const t = lc(trim('' + (node.type ?? '')));
	if (!length(t))
		fail(label + ': protocol type is required.');

	if (t == 'http' || t == 'https')
		fail(label + ': HTTP outbound is not supported by honk.');

	if (t == 'raw')
		return compileRawNode(label, node.raw_link);

	const host = authorityHost(node.server, label);
	const port = parseNodePort(node.server_port, label);
	const params = [];
	let url = '';

	if (t == 'hysteria2' || t == 'hy2') {
		url = 'hysteria2://' + percentEncode(requirePassword(node, label)) + '@' + host + ':' + port;
		appendTlsParams(params, node);
		if (nonEmpty(node.server_ports)) {
			const ranges = map(splitTokens(node.server_ports), tok =>
				parsePortRange(tok) || fail(label + ': invalid port hopping entry "' + tok + '".'));
			if (length(ranges)) {
				const sorted = sort([ ...ranges ], (x, y) => (x.a - y.a) || (x.b - y.b));
				for (let i = 1; i < length(sorted); i++) {
					if (sorted[i].a <= sorted[i - 1].b)
						fail(label + ': port hopping ranges overlap or contain duplicate ports (' + sorted[i - 1].text + ', ' + sorted[i].text + ').');
				}
				queryPush(params, 'mport', join(',', map(ranges, r => r.text)));
				const hopSec = parseSeconds(node.hop_interval, 5, label, 'hop interval');
				if (hopSec != null)
					push(params, 'mhop=' + hopSec);
			}
		}
		if (node.obfs_type == 'salamander') {
			if (!nonEmpty(node.obfs_password))
				fail(label + ': obfuscation password is required for Salamander.');
			queryPush(params, 'obfs', 'salamander');
			queryPush(params, 'obfs-password', '' + node.obfs_password);
		}
		const up = parseUIntOpt(node.up_mbps, 0, 1000000, label, 'upload bandwidth');
		const down = parseUIntOpt(node.down_mbps, 0, 1000000, label, 'download bandwidth');
		if (up != null && up > 0) push(params, 'upmbps=' + up);
		if (down != null && down > 0) push(params, 'downmbps=' + down);
	} else if (t == 'vless') {
		const uuid = parseUuid(node.uuid, label);
		url = 'vless://' + percentEncode(uuid) + '@' + host + ':' + port;
		const sec = lc(trim('' + (node.security ?? 'tls'))) || 'tls';
		if (sec == 'reality') {
			const pk = trim('' + (node.reality_public_key ?? ''));
			if (!length(pk))
				fail(label + ': Reality public key is required.');
			queryPush(params, 'security', 'reality');
			if (nonEmpty(node.tls_sni))
				queryPush(params, 'sni', trim('' + node.tls_sni));
			queryPush(params, 'pbk', pk);
			if (nonEmpty(node.reality_short_id)) {
				const sid = trim('' + node.reality_short_id);
				if (length(sid) > 16 || (length(sid) % 2) != 0 || !match(sid, /^[0-9a-fA-F]*$/))
					fail(label + ': Reality Short ID must be even-length hex (at most 16 chars).');
				queryPush(params, 'sid', sid);
			}
			if (nonEmpty(node.reality_spider_x))
				queryPush(params, 'spx', trim('' + node.reality_spider_x));
		} else if (sec == 'tls') {
			queryPush(params, 'security', 'tls');
			appendTlsParams(params, node);
		} else if (sec == 'none') {
			queryPush(params, 'security', 'none');
		} else {
			fail(label + ': unsupported VLESS security "' + sec + '".');
		}
		if (nonEmpty(node.flow)) {
			const flow = trim('' + node.flow);
			if (index([ 'xtls-rprx-vision', 'xtls-rprx-vision-udp443' ], flow) < 0)
				fail(label + ': unsupported VLESS flow "' + flow + '".');
			if (sec == 'none' || (lc(trim('' + (node.transport ?? 'tcp'))) || 'tcp') != 'tcp')
				fail(label + ': VLESS flow requires TCP transport with TLS or Reality.');
			queryPush(params, 'flow', flow);
		}
		if (nonEmpty(node.packet_encoding)) {
			const pe = trim('' + node.packet_encoding);
			if (index([ 'auto', 'none', 'xudp', 'uot-v2' ], pe) < 0)
				fail(label + ': unsupported VLESS packet encoding "' + pe + '".');
			queryPush(params, 'packetEncoding', pe);
		}
		appendStreamTransport(params, node, label, true);
	} else if (t == 'trojan') {
		url = 'trojan://' + percentEncode(requirePassword(node, label)) + '@' + host + ':' + port;
		appendTlsParams(params, node);
		appendStreamTransport(params, node, label, true);
	} else if (t == 'shadowsocks' || t == 'ss') {
		const method = lc(trim('' + (node.method ?? '')));
		const reqLen = SS_METHODS[method];
		if (reqLen == null)
			fail(label + ': ' + (length(method) ? 'unsupported Shadowsocks method "' + method + '".' : 'encryption method is required.'));
		const pass = requirePassword(node, label);
		if (reqLen > 0) {
			const psks = split(pass, ':');
			if (method == '2022-blake3-chacha20-poly1305' && length(psks) > 1)
				fail(label + ': 2022-blake3-chacha20-poly1305 accepts only a single Base64 PSK.');
			for (let k in psks) {
				if (length(b64dec(k) ?? '') != reqLen)
					fail(label + ': Shadowsocks 2022 password must be Base64-encoded ' + reqLen + '-byte key(s).');
			}
		}
		url = 'ss://' + b64UrlNoPad(method + ':' + pass) + '@' + host + ':' + port;
	} else if (t == 'tuic') {
		const uuid = parseUuid(node.uuid, label);
		url = 'tuic://' + percentEncode(uuid) + ':' + percentEncode(requirePassword(node, label)) + '@' + host + ':' + port;
		appendTlsParams(params, node);
		if (nonEmpty(node.congestion_control)) {
			const cc = lc(trim('' + node.congestion_control));
			if (index([ 'cubic', 'bbr', 'new_reno' ], cc) < 0)
				fail(label + ': unsupported TUIC congestion control "' + cc + '".');
			queryPush(params, 'congestion_control', cc);
		}
		if (nonEmpty(node.tls_alpn)) {
			const alpn = splitTokens(node.tls_alpn);
			if (length(alpn))
				queryPush(params, 'alpn', join(',', alpn));
		}
	} else if (t == 'anytls') {
		url = 'anytls://' + percentEncode(requirePassword(node, label)) + '@' + host + ':' + port;
		appendTlsParams(params, node);
		const timeoutSec = parseSeconds(node.idle_session_timeout, 1, label, 'idle session timeout');
		if (timeoutSec != null)
			push(params, 'idle_session_timeout=' + timeoutSec);
		const minIdle = parseUIntOpt(node.min_idle_session, 0, 65535, label, 'min idle sessions');
		if (minIdle != null && minIdle > 0)
			push(params, 'min_idle_session=' + minIdle);
	} else if (t == 'socks' || t == 'socks5') {
		let auth = '';
		const user = nonEmpty(node.username) ? '' + node.username : '';
		const pass = nonEmpty(node.password) ? '' + node.password : '';
		if (length(user) > 255)
			fail(label + ': SOCKS5 username must be at most 255 bytes.');
		if (length(pass) > 255)
			fail(label + ': SOCKS5 password must be at most 255 bytes.');
		if (length(user) || length(pass))
			auth = percentEncode(user) + (length(pass) ? ':' + percentEncode(pass) : '') + '@';
		url = 'socks5://' + auth + host + ':' + port;
	} else if (t == 'vmess') {
		const uuid = parseUuid(node.uuid, label);
		const scy = lc(trim('' + (node.vmess_cipher ?? 'auto'))) || 'auto';
		if (index([ 'auto', 'aes-128-gcm' ], scy) < 0)
			fail(label + ': VMess cipher must be "auto" or "aes-128-gcm" (got "' + scy + '").');
		// honk's decode_full_base64_authority only strips the literal "auto:" prefix
		// before UUID parsing; the actual VMess cipher is read from the scy= query param.
		const authority = b64enc('auto:' + uuid + '@' + host + ':' + port);
		url = 'vmess://' + authority;
		const tlsOn = node.tls == '1';
		queryPush(params, 'tls', tlsOn ? '1' : '0');
		queryPush(params, 'scy', scy);
		if (tlsOn)
			appendTlsParams(params, node);
		if (nonEmpty(node.packet_encoding)) {
			const pe = trim('' + node.packet_encoding);
			if (pe != 'none' && pe != 'uot-v2')
				fail(label + ': VMess packet encoding must be "none" or "uot-v2".');
			if (pe == 'uot-v2')
				queryPush(params, 'packetEncoding', 'uot-v2');
		}
		appendStreamTransport(params, node, label, true);
	} else if (t == 'juicity') {
		const uuid = parseUuid(node.uuid, label);
		url = 'juicity://' + percentEncode(uuid) + ':' + percentEncode(requirePassword(node, label)) + '@' + host + ':' + port;
		appendTlsParams(params, node);
	} else if (t == 'wireguard' || t == 'wg') {
		const checkWgKey = (val, fieldName) => {
			const k = trim('' + (val ?? ''));
			if (!length(k))
				fail(label + ': WireGuard ' + fieldName + ' is required.');
			if (length(b64dec(k) ?? '') != 32)
				fail(label + ': WireGuard ' + fieldName + ' must be a base64-encoded 32-byte key.');
			return k;
		};
		const priv = checkWgKey(node.wg_private_key, 'private key');
		const pub = checkWgKey(node.wg_public_key, 'peer public key');
		const addrs = splitTokens(node.wg_address);
		if (!length(addrs))
			fail(label + ': WireGuard local address is required.');
		let v4Count = 0, v6Count = 0;
		for (let a in addrs) {
			if (parseIp4Cidr(a) != null) v4Count++;
			else if (parseIp6Cidr(a) != null) v6Count++;
			else fail(label + ': invalid WireGuard local address "' + a + '".');
		}
		if (v4Count > 1 || v6Count > 1)
			fail(label + ': WireGuard supports at most one IPv4 and one IPv6 local address.');
		url = 'wireguard://' + percentEncode(priv) + '@' + host + ':' + port;
		queryPush(params, 'publickey', pub);
		queryPush(params, 'address', join(',', addrs));
		if (nonEmpty(node.wg_preshared_key))
			queryPush(params, 'presharedkey', checkWgKey(node.wg_preshared_key, 'pre-shared key'));
		if (nonEmpty(node.wg_allowed_ips)) {
			const allowed = splitTokens(node.wg_allowed_ips);
			for (let a in allowed) {
				if (parseIp4Cidr(a) == null && parseIp6Cidr(a) == null)
					fail(label + ': invalid WireGuard allowed IP "' + a + '".');
			}
			if (length(allowed))
				queryPush(params, 'allowedips', join(',', allowed));
		}
		if (nonEmpty(node.wg_reserved))
			queryPush(params, 'reserved', trim('' + node.wg_reserved));
		const mtu = parseUIntOpt(node.wg_mtu, v6Count > 0 ? 1280 : 576, 65472, label, 'WireGuard MTU');
		if (mtu != null)
			push(params, 'mtu=' + mtu);
		const ka = parseUIntOpt(node.wg_keepalive, 0, 65535, label, 'WireGuard keepalive');
		if (ka != null && ka > 0)
			push(params, 'keepalive=' + ka);
	} else {
		fail(label + ': unsupported protocol "' + t + '".');
	}

	if (length(params))
		url += '?' + join('&', params);
	url += '#' + percentEncode(label);
	return { name: label, kind: 'link', link: url };
}

function compileSubscription(sub, nodeNameMap) {
	if (type(sub) != 'object')
		fail('Invalid subscription definition.');
	const name = trim('' + (sub.name ?? ''));
	if (!match(name, /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/))
		fail((name || 'Subscription') + ': name must start with a letter/digit and contain only letters, digits, "_" or "-".');
	if (index(RESERVED_NAMES, lc(name)) >= 0)
		fail(name + ': reserved name cannot be used for a subscription.');
	const url = trim('' + (sub.url ?? ''));
	if (!match(lc(url), /^https?:\/\/[^ \t\r\n]+$/))
		fail(name + ': enter a valid HTTP(S) subscription URL.');
	quoteDae(url, name + ' URL');

	let interval = 86400;
	if (nonEmpty(sub.interval)) {
		const iv = trim('' + sub.interval);
		if (!match(iv, /^[0-9]+$/) || int(iv) < 60)
			fail(name + ': update interval must be at least 60 seconds.');
		interval = int(iv);
	}

	const rawProxy = trim('' + (sub.proxy ?? 'direct')) || 'direct';
	let routeMode = 'direct';
	let pullNode = '';
	if (lc(rawProxy) == 'direct') {
		routeMode = 'direct';
	} else if (lc(rawProxy) == 'routing') {
		routeMode = 'routing';
	} else {
		if (!nodeNameMap[rawProxy])
			fail(name + ': pull proxy "' + rawProxy + '" is not an enabled manual node.');
		routeMode = 'node';
		pullNode = rawProxy;
	}

	const ua = nonEmpty(sub.ua) ? trim('' + sub.ua) : '';
	if (length(ua))
		quoteDae(ua, name + ' User-Agent');

	const incFilter = nonEmpty(sub.filter) ? trim('' + sub.filter) : '';
	const excFilter = nonEmpty(sub.exclude_filter) ? trim('' + sub.exclude_filter) : '';
	if (length(incFilter))
		quoteDae(incFilter, name + ' include filter');
	if (length(excFilter))
		quoteDae(excFilter, name + ' exclude filter');

	return {
		name,
		url,
		interval,
		cache: sub.cache != '0',
		ua,
		routeMode,
		pullNode,
		filter: incFilter,
		exclude_filter: excFilter
	};
}

// Shared DAE block scanner respecting honk dialect quoting and comments.
// Returns top-level blocks (with depth-1 children) and validates braces/quotes when strict=true.
function scanDaeBlocks(raw, strict) {
	const text = replace(replace(raw, /^\xef\xbb\xbf/, ''), /\r\n/g, '\n');
	const lines = splitLines(text);
	const blocks = [];
	const stack = [];

	for (let li = 0; li < length(lines); li++) {
		const line = lines[li];
		const lineNo = li + 1;
		let quote = '';
		let tokenStart = true;
		let headerBuf = '';

		for (let ci = 0; ci < length(line); ci++) {
			const ch = substr(line, ci, 1);
			if (quote != '') {
				if (ch == '\\' && ci + 1 < length(line)) {
					if (length(stack) <= 1)
						headerBuf += substr(line, ci, 2);
					ci++;
					continue;
				}
				if (length(stack) <= 1)
					headerBuf += ch;
				if (ch == quote)
					quote = '';
				continue;
			}
			if (ch == '#' && tokenStart)
				break;
			if (strict && ch == '/' && substr(line, ci, 2) == '/*' && tokenStart)
				fail('Line ' + lineNo + ': block comments (/* ... */) are not supported in honk .dae files. Use # comments.');
			if ((ch == "'" || ch == '"') && tokenStart) {
				quote = ch;
				tokenStart = false;
				if (length(stack) <= 1)
					headerBuf += ch;
				continue;
			}
			if (ch == '{') {
				if (strict && ci > 0) {
					const prev = substr(line, ci - 1, 1);
					if (prev != ' ' && prev != '\t' && prev != '{')
						fail('Line ' + lineNo + ': missing whitespace before "{" (write "block {", not "block{").');
				}
				const name = trim(headerBuf);
				const frame = {
					name,
					startLine: li,
					openCol: ci,
					endLine: -1,
					closeCol: -1,
					depth: length(stack),
					children: []
				};
				if (frame.depth == 0) {
					if (strict && !length(name))
						fail('Line ' + lineNo + ': unexpected unnamed top-level block.');
					push(blocks, frame);
				} else if (frame.depth == 1) {
					push(stack[0].children, frame);
				}
				push(stack, frame);
				headerBuf = '';
				tokenStart = true;
				continue;
			}
			if (ch == '}') {
				if (!length(stack)) {
					if (strict)
						fail('Line ' + lineNo + ': unmatched closing brace "}".');
					headerBuf = '';
					tokenStart = true;
					continue;
				}
				const top = pop(stack);
				top.endLine = li;
				top.closeCol = ci;
				headerBuf = '';
				tokenStart = true;
				continue;
			}
			if (ch == ' ' || ch == '\t') {
				if (length(stack) <= 1 && length(headerBuf))
					headerBuf += ch;
				tokenStart = true;
				continue;
			}
			if (ch == '(' || ch == ',' || ch == ':') {
				if (length(stack) <= 1)
					headerBuf += ch;
				tokenStart = true;
				continue;
			}
			if (length(stack) <= 1)
				headerBuf += ch;
			tokenStart = false;
		}

		if (strict && quote != '')
			fail('Line ' + lineNo + ': unterminated quote (' + quote + ') on line.');
		if (strict && length(stack) == 0 && length(trim(headerBuf)) > 0)
			fail('Line ' + lineNo + ': unexpected top-level statement "' + trim(headerBuf) + '" outside a block.');
	}

	if (strict) {
		if (length(stack) > 0) {
			const unclosed = stack[length(stack) - 1];
			fail('Line ' + (unclosed.startLine + 1) + ': unclosed block "' + (unclosed.name || '{') + '".');
		}
		if (!length(blocks))
			fail('Configuration must contain at least one top-level block (e.g. dns {}, routing {}).');
	}

	return { lines, blocks };
}

function scanDaeDocument(raw) {
	return scanDaeBlocks(raw, true);
}

function extractBlockBody(lines, blk) {
	if (blk.startLine == blk.endLine)
		return trim(substr(lines[blk.startLine], blk.openCol + 1, blk.closeCol - blk.openCol - 1));
	const parts = [];
	const firstTail = trim(substr(lines[blk.startLine], blk.openCol + 1));
	if (length(firstTail))
		push(parts, '    ' + firstTail);
	for (let i = blk.startLine + 1; i < blk.endLine; i++)
		push(parts, lines[i]);
	const lastHead = trim(substr(lines[blk.endLine], 0, blk.closeCol));
	if (length(lastHead))
		push(parts, '    ' + lastHead);
	return join('\n', parts);
}

function scanSubBlockNames(bodyText) {
	return filter(map(scanDaeBlocks(bodyText, false).blocks, b => replace(b.name, /^['"]|['"]$/g, '')), nm => length(nm) > 0);
}

function inspectUserGlobal(bodyText, seenKeys) {
	for (let rawLine in splitLines(bodyText)) {
		const line = trim(rawLine);
		if (!length(line) || substr(line, 0, 1) == '#')
			continue;
		const m = match(line, /^'([a-zA-Z_][a-zA-Z0-9_]*)'[ \t]*:/) ||
		          match(line, /^"([a-zA-Z_][a-zA-Z0-9_]*)"[ \t]*:/) ||
		          match(line, /^([a-zA-Z_][a-zA-Z0-9_]*)[ \t]*:/);
		if (!m)
			continue;
		const key = lc(m[1]);
		if (MANAGED_GLOBAL_ERRORS[key])
			fail(MANAGED_GLOBAL_ERRORS[key]);
		if (seenKeys[key])
			fail('Duplicate key in global {}: ' + key);
		seenKeys[key] = true;
	}
}

function inspectRoutingFallback(bodyText) {
	let target = '';
	for (let rawLine in splitLines(bodyText)) {
		const line = trim(replace(rawLine, /(^|[ \t])#.*$/, ''));
		const m = match(line, /^(fallback|default):[ \t]*(.+)$/);
		if (!m)
			continue;
		const val = trim(replace(trim(m[2]), /\([^)]*\)$/, ''));
		const bare = replace(val, /^['"]|['"]$/g, '');
		if (length(bare) && index([ 'direct', 'block' ], lc(bare)) < 0)
			target = bare;
		else
			target = '';
	}
	return target;
}

function inspectDnsAndInjectBypass(dnsBody, bypassIps, negate) {
	if (!length(bypassIps))
		return dnsBody;

	const scanned = scanDaeBlocks(dnsBody, false);
	const routingBlk = filter(scanned.blocks, b => lc(b.name) == 'routing')[0];
	const upstreamBlk = filter(scanned.blocks, b => lc(b.name) == 'upstream')[0];
	let directTarget = match(dnsBody, /(^|\n)[ \t]*cn_direct[ \t]*(\{|:)/) ? 'cn_direct' : '';
	if (!directTarget && upstreamBlk) {
		const m = match(extractBlockBody(scanned.lines, upstreamBlk), /(^|\n)[ \t]*([a-zA-Z0-9_.-]+)[ \t]*:[^\n]*->[ \t]*direct[ \t]*(#[^\n]*)?(\n|$)/);
		if (m) directTarget = m[2];
	}
	if (!routingBlk || !directTarget) {
		warn('Warning: ACL DNS bypass injection skipped (missing routing {} or direct DNS target in dns {}).\n');
		return dnsBody;
	}
	const targetBlk = filter(routingBlk.children, c => lc(c.name) == 'request')[0] || routingBlk;
	const indent = targetBlk == routingBlk ? '        ' : '            ';
	const injected = indent + (negate ? '!sip(' : 'sip(') + join(', ', map(bypassIps, formatIpArg)) + ') -> ' + directTarget;
	const out = [];
	for (let li = 0; li < length(scanned.lines); li++) {
		if (li == targetBlk.startLine) {
			const line = scanned.lines[li];
			const tail = trim(substr(line, targetBlk.openCol + 1));
			if (length(tail) && substr(tail, 0, 1) != '#')
				push(out, substr(line, 0, targetBlk.openCol + 1), injected, indent + tail);
			else
				push(out, line, injected);
		} else {
			push(out, scanned.lines[li]);
		}
	}
	return join('\n', out);
}

function parseClientSets(uci, ov, opts) {
	const macs = [];
	const ip4s = [];
	const ip6s = [];
	for (let opt in opts) {
		const val = (ov != null && exists(ov, opt)) ? ov[opt] : uci.get('honkgate', 'config', opt);
		for (let raw in splitTokens(val)) {
			const item = lc(raw);
			const v4 = parseIp4Cidr(item);
			const v6 = v4 == null ? parseIp6Cidr(item) : null;
			if (match(item, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
				push(macs, item);
			else if (v4 != null)
				push(ip4s, v4);
			else if (v6 != null)
				push(ip6s, v6);
			else
				fail('Invalid access control entry "' + raw + '".');
		}
	}
	return { macs: unique(macs), ip4s: unique(ip4s), ip6s: unique(ip6s) };
}

function loadOverrides(overridePath) {
	if (!overridePath)
		return null;
	const raw = fs.readfile(overridePath);
	if (raw == null)
		fail('Could not read override file.');
	let ov;
	try {
		ov = json(raw);
	} catch (e) {
		fail('Invalid override JSON: ' + e);
	}
	return type(ov) == 'object' ? ov : null;
}

function collectSources(uci, ov, checkSkeleton) {
	const rawNodes = [];
	const rawSubs = [];
	if (type(ov?.nodes) == 'array') {
		for (let n in ov.nodes)
			push(rawNodes, n);
	} else {
		uci.foreach('honkgate', 'node', sec => { push(rawNodes, sec); });
	}
	if (type(ov?.subscriptions) == 'array') {
		for (let s in ov.subscriptions)
			push(rawSubs, s);
	} else {
		uci.foreach('honkgate', 'subscription', sec => { push(rawSubs, sec); });
	}

	const compiledNodes = [];
	const nodeNames = {};
	const nodeKinds = {};
	for (let n in rawNodes) {
		if (type(n) != 'object' || n.enabled == '0')
			continue;
		const built = compileNode(n);
		if (nodeNames[built.name])
			fail('Duplicate proxy node name: ' + built.name);
		nodeNames[built.name] = true;
		nodeKinds[built.name] = built.kind;
		push(compiledNodes, built);
	}

	// Verify chain hops reference existing enabled non-chain nodes (prevents self-loops and cycles)
	for (let n in compiledNodes) {
		if (n.kind == 'chain') {
			for (let hop in n.hops) {
				if (hop == n.name)
					fail(n.name + ': proxy chain cannot reference itself.');
				if (!nodeNames[hop])
					fail(n.name + ': chain hop "' + hop + '" is not an enabled manual node.');
				if (nodeKinds[hop] == 'chain')
					fail(n.name + ': chain hop "' + hop + '" cannot reference another proxy chain.');
			}
		}
	}

	const compiledSubs = [];
	const subNames = {};
	for (let s in rawSubs) {
		if (type(s) != 'object' || s.enabled == '0')
			continue;
		const built = compileSubscription(s, nodeNames);
		if (subNames[built.name])
			fail('Duplicate subscription name: ' + built.name);
		subNames[built.name] = true;
		push(compiledSubs, built);
	}

	if (!length(compiledNodes) && !length(compiledSubs)) {
		if (checkSkeleton) {
			push(compiledNodes, {
				name: 'honkgate-skeleton',
				kind: 'link',
				link: 'socks5://127.0.0.1:1080#honkgate-skeleton'
			});
		} else {
			fail('No enabled proxy nodes or subscriptions. Enable at least one on the Node management page.');
		}
	}

	return { nodes: compiledNodes, nodeNames, subs: compiledSubs, subNames };
}

function makePullGroupName(nodeName, usedNames) {
	let slug = replace(lc(nodeName), /[^a-z0-9_-]+/g, '_');
	slug = replace(slug, /^_+|_+$/g, '');
	if (!length(slug))
		slug = 'node';
	let cand = 'pull_' + substr(slug, 0, 48);
	if (!usedNames[cand]) {
		usedNames[cand] = true;
		return cand;
	}
	let idx = 2;
	while (usedNames[cand + '_' + idx])
		idx++;
	const finalName = cand + '_' + idx;
	usedNames[finalName] = true;
	return finalName;
}

function buildSubFilterExpr(sub) {
	const parts = [ 'subtag(' + quoteDae(sub.name, sub.name) + ')' ];
	if (length(sub.filter))
		push(parts, 'name(regex: ' + quoteDae(sub.filter, sub.name + ' filter') + ')');
	if (length(sub.exclude_filter))
		push(parts, '!name(regex: ' + quoteDae(sub.exclude_filter, sub.name + ' exclude_filter') + ')');
	return join(' && ', parts);
}

function resolveLanInterfaces(uci, ov, dump) {
	const raw = (ov != null && exists(ov, 'listen_interfaces'))
		? ov.listen_interfaces
		: uci.get('honkgate', 'config', 'listen_interfaces');
	let ifaces = splitTokens(raw);
	if (!length(ifaces)) {
		let lanDev = 'br-lan';
		if (type(dump?.interface) == 'array') {
			for (let iface in dump.interface) {
				if (iface?.interface == 'lan' && iface?.l3_device) {
					lanDev = iface.l3_device;
					break;
				}
			}
		}
		ifaces = [ lanDev ];
	}
	const valid = [];
	for (let dev in unique(ifaces)) {
		if (lc(dev) == 'lo' || lc(dev) == 'auto' || dev == 'dae0')
			fail('Invalid LAN listen interface "' + dev + '" (cannot use lo, auto, or dae0).');
		if (!match(dev, /^[a-zA-Z0-9_.-]{1,15}$/))
			fail('Invalid LAN listen interface name "' + dev + '".');
		push(valid, dev);
	}
	if (!length(valid))
		fail('At least one LAN listen interface is required.');
	return valid;
}

function resolveWanInterfaces(uci, ov) {
	const raw = (ov != null && exists(ov, 'wan_interface'))
		? ov.wan_interface
		: (uci.get('honkgate', 'config', 'wan_interface') ?? 'auto');
	const tokens = unique(splitTokens(raw));
	if (!length(tokens) || (length(tokens) == 1 && lc(tokens[0]) == 'none'))
		return [];
	for (let tok in tokens) {
		const lower = lc(tok);
		if (lower == 'auto' || lower == 'none') {
			if (length(tokens) > 1)
				fail('WAN interface "' + tok + '" cannot be combined with other interfaces.');
			continue;
		}
		if (lower == 'lo' || tok == 'dae0')
			fail('Invalid WAN interface "' + tok + '" (cannot use lo or dae0).');
		if (!match(tok, /^[a-zA-Z0-9_.-]{1,15}$/))
			fail('Invalid WAN interface name "' + tok + '".');
	}
	return tokens;
}

function expandIp6Key(cidr) {
	const parts = split(lc(cidr), '/');
	const addr = parts[0] ?? '';
	const pref = parts[1] ?? '128';
	const halves = split(addr, '::');
	let left = (length(halves) > 0 && length(halves[0])) ? split(halves[0], ':') : [];
	let right = (length(halves) > 1 && length(halves[1])) ? split(halves[1], ':') : [];
	const missing = 8 - length(left) - length(right);
	const full = [ ...left ];
	for (let i = 0; i < missing; i++)
		push(full, '0');
	for (let g in right)
		push(full, g);
	return join(':', map(full, g => substr('0000' + g, -4))) + '/' + int(pref);
}

function collectLocalInterfaceIps(dump) {
	const ips = [];
	const seen = {};
	const addV4 = (raw) => {
		const addr = trim('' + (raw ?? ''));
		if (!length(addr) || substr(addr, 0, 4) == '127.')
			return;
		const cidr = parseIp4Cidr(addr);
		if (cidr != null && !seen[cidr]) {
			seen[cidr] = true;
			push(ips, cidr);
		}
	};
	const addV6 = (raw) => {
		const addr = lc(trim('' + (raw ?? '')));
		if (!length(addr) || addr == '::1' || substr(addr, 0, 5) == 'fe80:')
			return;
		const cidr = parseIp6Cidr(addr);
		if (cidr == null)
			return;
		const key = expandIp6Key(cidr);
		if (!seen[key]) {
			seen[key] = true;
			push(ips, cidr);
		}
	};

	if (type(dump?.interface) == 'array') {
		for (let iface in dump.interface) {
			if (iface?.interface == 'loopback' || iface?.l3_device == 'lo')
				continue;
			if (type(iface?.['ipv4-address']) == 'array') {
				for (let entry in iface['ipv4-address'])
					addV4(entry?.address);
			}
			if (type(iface?.['ipv6-address']) == 'array') {
				for (let entry in iface['ipv6-address'])
					addV6(entry?.address);
			}
			if (type(iface?.['ipv6-prefix-assignment']) == 'array') {
				for (let entry in iface['ipv6-prefix-assignment'])
					addV6(entry?.['local-address']?.address);
			}
		}
	}

	const inet6 = fs.readfile('/proc/net/if_inet6');
	if (inet6 != null) {
		for (let line in splitLines(inet6)) {
			const cols = split(trim(line), /[ \t]+/);
			if (length(cols) < 6)
				continue;
			const hex = lc(cols[0]);
			const scope = lc(cols[3]);
			const dev = cols[5];
			if (scope != '00' || dev == 'lo' || dev == 'dae0' || !match(hex, /^[0-9a-f]{32}$/))
				continue;
			const groups = [];
			for (let i = 0; i < 32; i += 4)
				push(groups, replace(substr(hex, i, 4), /^0+([0-9a-f])/, '$1'));
			addV6(join(':', groups));
		}
	}
	return sort(ips);
}

function cmdPrepare(src, dst, opts) {
	const raw = fs.readfile(src);
	if (raw == null)
		fail('Could not read configuration file: ' + src);

	const doc = scanDaeDocument(raw);
	const uci = cursor();
	const ov = loadOverrides(opts?.override);
	const cfgOpt = (k, def) => (ov != null && exists(ov, k)) ? ov[k] : (uci.get('honkgate', 'config', k) ?? def);
	const checkSkeleton = !!opts?.skeleton;

	// Check forbidden top-level blocks and classify allowed user blocks
	const globalBodies = [];
	const userGlobalKeys = {};
	const dnsBodies = [];
	const routingBodies = [];
	const groupBodies = [];
	const assetsBodies = [];
	const otherBlocks = [];
	let userGroupNames = [];
	let userHasAssetsUi = false;

	for (let blk in doc.blocks) {
		const nm = lc(blk.name);
		if (nm == 'node')
			fail('Proxy nodes are managed on the Node management page. Remove node {} from config.dae.');
		if (nm == 'subscription')
			fail('Subscriptions are managed on the Node management page. Remove subscription {} from config.dae.');
		if (nm == 'experimental')
			fail('Dashboard and cache settings are managed on the Proxy settings page. Remove experimental {} from config.dae.');
		if (nm == 'datapath')
			fail('Datapath backend is managed automatically by HonkGate (TC eBPF). Remove datapath {} from config.dae.');
		if (nm == 'must_rules')
			fail('must_rules {} is not supported in honk. Use direct(must) rules inside routing {} instead.');

		const body = extractBlockBody(doc.lines, blk);
		if (nm == 'global') {
			if (length(blk.children) > 0)
				fail('Nested blocks are not allowed inside global {}.');
			inspectUserGlobal(body, userGlobalKeys);
			push(globalBodies, body);
		} else if (nm == 'dns') {
			push(dnsBodies, body);
		} else if (nm == 'routing') {
			push(routingBodies, body);
		} else if (nm == 'group') {
			push(groupBodies, body);
			for (let g in scanSubBlockNames(body))
				push(userGroupNames, g);
		} else if (nm == 'assets') {
			push(assetsBodies, body);
			for (let sub in scanSubBlockNames(body)) {
				if (lc(sub) == 'ui')
					userHasAssetsUi = true;
			}
		} else {
			push(otherBlocks, { name: blk.name, body });
		}
	}

	const sources = collectSources(uci, ov, checkSkeleton);

	// Global settings validation
	const ifaceDump = connect()?.call('network.interface', 'dump');
	const lanDevs = resolveLanInterfaces(uci, ov, ifaceDump);
	const wanDevs = resolveWanInterfaces(uci, ov);

	let dialMode = lc(trim('' + cfgOpt('dial_mode', 'domain++')));
	if (index([ 'ip', 'domain', 'domain+', 'domain++' ], dialMode) < 0)
		fail('Dial mode must be one of: domain++, domain+, domain, ip.');

	let logLevel = lc(trim('' + cfgOpt('log_level', 'info')));
	if (index([ 'error', 'warn', 'info', 'debug' ], logLevel) < 0)
		logLevel = 'info';

	const dataDir = getenv('HONK_DATA_DIR') || DEFAULT_DATA_DIR;

	// Panel / Clash API validation
	const panelEnabled = cfgOpt('panel_enabled', '0') == '1';
	const rawPort = trim('' + cfgOpt('panel_port', '9090'));
	const panelPort = (match(rawPort, /^[0-9]+$/) && int(rawPort) >= 1 && int(rawPort) <= 65535) ? int(rawPort) : 0;
	if (panelEnabled && panelPort == 0)
		fail('Dashboard listen port must be between 1 and 65535.');
	const panelSecret = '' + (cfgOpt('panel_secret', '') ?? '');
	if (panelEnabled) {
		if (!length(trim(panelSecret)))
			fail('Dashboard access secret is required when the dashboard is enabled.');
		quoteDae(panelSecret, 'Dashboard access secret');
	}

	// ACL & global proxy clients validation
	let aclMode = lc(trim('' + cfgOpt('acl_mode', 'all')));
	if (index([ 'all', 'bypass', 'proxy' ], aclMode) < 0)
		fail('Access control mode must be one of: all, bypass, proxy.');

	const acl = aclMode != 'all'
		? parseClientSets(uci, ov, [ 'acl_mac', 'acl_ipv4', 'acl_ipv6' ])
		: { macs: [], ip4s: [], ip6s: [] };
	const gcl = parseClientSets(uci, ov, [ 'global_clients' ]);

	if (aclMode == 'bypass') {
		const blocked = {};
		for (let x in [ ...acl.macs, ...acl.ip4s ]) blocked[x] = true;
		for (let x in acl.ip6s) blocked[expandIp6Key(x)] = true;
		for (let x in [ ...gcl.macs, ...gcl.ip4s, ...gcl.ip6s ]) {
			if (blocked[index(x, ':') >= 0 && index(x, '/') >= 0 ? expandIp6Key(x) : x])
				fail('Global proxy client conflicts with bypass list: ' + x);
		}
	}

	// Track all group names to ensure <= 250 and no node/group collision
	const usedNames = {};
	for (let nm in keys(sources.nodeNames))
		usedNames[nm] = true;
	const definedGroups = {};
	for (let g in userGroupNames) {
		if (sources.nodeNames[g])
			fail('Group name "' + g + '" conflicts with an enabled proxy node of the same name.');
		usedNames[g] = true;
		definedGroups[g] = true;
	}

	// Synthesize hidden pull groups for subscriptions pulling via a manual node
	const pullGroups = [];
	const pullGroupByNode = {};
	for (let s in sources.subs) {
		if (s.routeMode == 'node') {
			if (!pullGroupByNode[s.pullNode]) {
				const gname = makePullGroupName(s.pullNode, usedNames);
				pullGroupByNode[s.pullNode] = gname;
				definedGroups[gname] = true;
				push(pullGroups, { name: gname, node: s.pullNode });
			}
			s.resolvedRoute = pullGroupByNode[s.pullNode];
		} else {
			s.resolvedRoute = s.routeMode;
		}
	}

	// Synthesize default groups when user config.dae has no group {} block
	const synthGroups = [];
	const hasUserGroups = length(groupBodies) > 0;
	if (!hasUserGroups) {
		const nodeNames = map(sources.nodes, n => n.name);
		const subFilters = map(sources.subs, buildSubFilterExpr);
		const nCount = length(nodeNames);
		const sCount = length(subFilters);
		const quotedNodeList = join(', ', map(nodeNames, nm => quoteDae(nm, nm)));

		if (nCount > 0 && sCount == 0) {
			definedGroups['main-out'] = true;
			push(synthGroups, [
				'    main-out {',
				'        filter: name(' + quotedNodeList + ')',
				'        policy: selector',
				'        default: ' + quoteDae(nodeNames[0], nodeNames[0]),
				'        interrupt_connections: true',
				'    }'
			]);
		} else {
			definedGroups['auto'] = true;
			const autoLines = [ '    auto {' ];
			for (let expr in subFilters)
				push(autoLines, '        filter: ' + expr);
			push(autoLines, '        policy: score', '    }');
			push(synthGroups, autoLines);

			if (nCount > 0) {
				definedGroups['manual'] = true;
				push(synthGroups, [
					'    manual {',
					'        filter: name(' + quotedNodeList + ')',
					'        policy: selector',
					'        default: ' + quoteDae(nodeNames[0], nodeNames[0]),
					'        interrupt_connections: true',
					'        final: auto',
					'    }'
				]);
			}

			definedGroups['main-out'] = true;
			push(synthGroups, [
				'    main-out {',
				'        filter: group(' + (nCount > 0 ? "'manual', 'auto'" : "'auto'") + ')',
				'        policy: selector',
				'        default: ' + (nCount > 0 ? "'manual'" : "'auto'"),
				'        interrupt_connections: true',
				'    }'
			]);
		}
	}

	if (length(keys(definedGroups)) > MAX_TOP_LEVEL_GROUPS)
		fail('Too many top-level proxy groups (honk supports at most ' + MAX_TOP_LEVEL_GROUPS + ').');

	// Determine routing proxy target for global_clients
	const combinedRoutingBody = join('\n', routingBodies);
	let proxyTarget = inspectRoutingFallback(combinedRoutingBody);
	const hasInclude = length(filter(otherBlocks, b => lc(b.name) == 'include')) > 0;
	if (length(proxyTarget) && !hasInclude && !definedGroups[proxyTarget])
		fail('Routing fallback target "' + proxyTarget + '" is not a defined proxy group.');
	if (!length(proxyTarget)) {
		if (definedGroups['main-out'])
			proxyTarget = 'main-out';
		else if (length(userGroupNames))
			proxyTarget = userGroupNames[0];
	}
	const gclIps = [ ...gcl.ip4s, ...gcl.ip6s ];
	if ((length(gcl.macs) > 0 || length(gclIps) > 0) && !length(proxyTarget))
		fail('Global proxy clients require a proxy group outbound in configuration.');

	// --- Emit compiled /var/run/honkgate/honk.dae ---
	const out = [
		'# Auto-generated by HonkGate - DO NOT EDIT DIRECTLY',
		''
	];

	// 1. global {}
	push(out, 'global {');
	if (length(wanDevs))
		push(out, '    wan_interface: ' + join(', ', wanDevs));
	push(out,
		'    lan_interface: ' + join(', ', lanDevs),
		'    log_level: ' + logLevel,
		'    dial_mode: ' + dialMode,
		'    data_dir: ' + quoteDae(dataDir, 'data_dir'),
		"    log_file: ''",
		'    store_subscribe: true'
	);
	if (!userGlobalKeys['nfqueue_enable'])
		push(out, '    nfqueue_enable: true');
	if (!userGlobalKeys['tcp_check_url'])
		push(out, '    tcp_check_url: ' + quoteDae(DEFAULT_TCP_CHECK_URL, 'tcp_check_url'));
	if (!userGlobalKeys['tcp_check_http_method'])
		push(out, '    tcp_check_http_method: HEAD');
	if (!userGlobalKeys['check_interval'])
		push(out, '    check_interval: ' + DEFAULT_CHECK_INTERVAL);
	if (!userGlobalKeys['bootstrap_resolver'])
		push(out, '    bootstrap_resolver: ' + quoteDae(DEFAULT_BOOTSTRAP_DNS, 'bootstrap_resolver'));
	for (let gb in globalBodies) {
		if (length(trim(gb)))
			push(out, index(gb, '\n') < 0 ? '    ' + trim(gb) : gb);
	}
	push(out, '}', '');

	// 2. node {}
	if (length(sources.nodes)) {
		push(out, 'node {');
		for (let n in sources.nodes) {
			if (n.kind == 'chain')
				push(out, '    ' + quoteDae(n.name, n.name) + ': ' + n.chain);
			else
				push(out, '    ' + quoteDae(n.name, n.name) + ': ' + quoteDae(n.link, n.name));
		}
		push(out, '}', '');
	}

	// 3. subscription {}
	if (length(sources.subs)) {
		push(out, 'subscription {');
		for (let s in sources.subs) {
			push(out, '    ' + s.name + ': ' + quoteDae(s.url, s.name) + ' {');
			if (length(s.ua))
				push(out, '        ua: ' + quoteDae(s.ua, s.name + ' ua'));
			push(out,
				'        interval: ' + s.interval + 's',
				'        cache: ' + (s.cache ? 'true' : 'false'),
				'        route: ' + s.resolvedRoute,
				'    }'
			);
		}
		push(out, '}', '');
	}

	// 4. group {}
	if (length(pullGroups) || length(synthGroups) || length(groupBodies)) {
		push(out, 'group {');
		for (let pg in pullGroups) {
			push(out,
				'    ' + pg.name + ' {',
				'        filter: name(' + quoteDae(pg.node, pg.node) + ')',
				'        policy: selector',
				'        default: ' + quoteDae(pg.node, pg.node),
				'    }'
			);
		}
		for (let gLines in synthGroups) {
			for (let l in gLines)
				push(out, l);
		}
		for (let gb in groupBodies) {
			if (length(trim(gb)))
				push(out, gb);
		}
		push(out, '}', '');
	}

	// 5. dns {} (with optional bypass IP fallback in dns.routing)
	const localIps = collectLocalInterfaceIps(ifaceDump);
	const aclIps = [ ...acl.ip4s, ...acl.ip6s ];
	const allowMacs = aclMode == 'proxy' ? unique([ ...acl.macs, ...gcl.macs ]) : [];
	const allowIps = aclMode == 'proxy' ? unique([ ...aclIps, ...gclIps, ...(length(wanDevs) ? localIps : []) ]) : [];
	for (let db in dnsBodies) {
		let patched = db;
		if (aclMode == 'bypass' && length(aclIps) > 0)
			patched = inspectDnsAndInjectBypass(db, aclIps, false);
		else if (aclMode == 'proxy' && !length(allowMacs))
			patched = length(allowIps) > 0
				? inspectDnsAndInjectBypass(db, allowIps, true)
				: inspectDnsAndInjectBypass(db, [ '0.0.0.0/0', '::/0' ], false);
		push(out, 'dns {', patched, '}', '');
	}

	// 6. routing {} (gateway self-protection + ACL + global_clients + user rules)
	push(out,
		'routing {',
		'    # Gateway self-protection (anti-loop & LAN/private/local IP bypass)',
		'    pname(dnsmasq) -> direct(must)',
		'    dip(geoip: private) && !dport(53) -> direct(must)'
	);
	if (length(localIps))
		push(out, '    dip(' + join(', ', map(localIps, formatIpArg)) + ') && !dport(53) -> direct(must)');
	push(out,
		"    dip(224.0.0.0/3, 'ff00::/8') -> direct(must)"
	);

	if (aclMode == 'bypass') {
		if (length(acl.macs))
			push(out, '    mac(' + join(', ', acl.macs) + ') -> direct(must)');
		if (length(aclIps))
			push(out, '    sip(' + join(', ', map(aclIps, formatIpArg)) + ') -> direct(must)');
	} else if (aclMode == 'proxy') {
		if (!length(allowMacs) && !length(allowIps)) {
			push(out, "    dip(0.0.0.0/0, '::/0') -> direct(must)");
		} else {
			const conds = [];
			if (length(allowMacs))
				push(conds, '!mac(' + join(', ', allowMacs) + ')');
			if (length(allowIps))
				push(conds, '!sip(' + join(', ', map(allowIps, formatIpArg)) + ')');
			push(out, '    ' + join(' && ', conds) + ' -> direct(must)');
		}
	}

	const formattedProxyTarget = length(proxyTarget) ? formatDaeIdent(proxyTarget, 'routing target') : '';
	if (length(gcl.macs))
		push(out, '    mac(' + join(', ', gcl.macs) + ') -> ' + formattedProxyTarget);
	if (length(gclIps))
		push(out, '    sip(' + join(', ', map(gclIps, formatIpArg)) + ') -> ' + formattedProxyTarget);

	if (length(trim(combinedRoutingBody))) {
		push(out, combinedRoutingBody);
	} else {
		push(out, '    fallback: ' + (length(formattedProxyTarget) ? formattedProxyTarget : 'direct'));
	}
	push(out, '}', '');

	// 7. experimental {}
	const dualStack = trim(fs.readfile('/proc/sys/net/ipv6/bindv6only', 16) ?? '') == '0';
	const listenHost = dualStack ? '[::]' : '0.0.0.0';
	push(out,
		'experimental {',
		'    clash_api {'
	);
	if (panelEnabled) {
		push(out,
			"        external_controller: '" + listenHost + ":" + panelPort + "'",
			"        external_ui: 'zashboard'",
			'        secret: ' + quoteDae(panelSecret, 'panel_secret'),
			"        default_mode: 'Rule'"
		);
	} else {
		push(out,
			"        external_controller: ''",
			"        external_ui: ''",
			"        default_mode: 'Rule'"
		);
	}
	push(out,
		'    }',
		'    cache_file {',
		'        enabled: true',
		'    }',
		'}',
		''
	);

	// 8. assets {}
	const emitSynthAssetsUi = panelEnabled && !userHasAssetsUi;
	if (length(assetsBodies) || emitSynthAssetsUi) {
		push(out, 'assets {');
		for (let ab in assetsBodies) {
			if (length(trim(ab)))
				push(out, ab);
		}
		if (emitSynthAssetsUi) {
			push(out,
				'    ui {',
				'        url: ' + quoteDae(DEFAULT_UI_URL, 'panel_ui_url'),
				'    }'
			);
		}
		push(out, '}', '');
	}

	// 9. Any other user blocks (e.g. include {})
	for (let ob in otherBlocks) {
		push(out, ob.name + ' {', ob.body, '}', '');
	}

	const content = join('\n', out);
	if (fs.writefile(dst, content) != length(content))
		fail('Could not write runtime configuration.');
}

function restartSignature(raw) {
	const norm = (text, skipRe) => join('\n', filter(map(splitLines(text), trim),
		l => length(l) && substr(l, 0, 1) != '#' && (!skipRe || !match(lc(l), skipRe))));
	const hotGlobal = /^['"]?(dial_mode|bootstrap_resolver|check_tolerance|max_concurrent_dials|udp_warm_node_count|shutdown_wait_connections)['"]?[ \t]*:/;
	const dnsScalar = /^['"]?(bind|max_cache_size|optimistic_cache[a-z_]*)['"]?[ \t]*:/;
	const doc = scanDaeBlocks(raw, false);
	const parts = [];
	for (let blk in doc.blocks) {
		const nm = lc(blk.name);
		if (index([ 'node', 'subscription', 'group', 'routing' ], nm) >= 0) continue;
		const body = extractBlockBody(doc.lines, blk);
		if (nm == 'global') {
			push(parts, 'global\n' + norm(body, hotGlobal));
		} else if (nm == 'dns') {
			const sub = scanDaeBlocks(body, false);
			const dp = [];
			for (let li = 0; li < length(sub.lines); li++) {
				const l = trim(sub.lines[li]);
				if (!length(filter(sub.blocks, cb => li >= cb.startLine && li <= cb.endLine)) && match(lc(l), dnsScalar))
					push(dp, l);
			}
			for (let cb in sub.blocks)
				if (lc(cb.name) == 'cache') push(dp, 'cache\n' + norm(extractBlockBody(sub.lines, cb)));
			if (length(dp)) push(parts, 'dns\n' + join('\n', dp));
		} else {
			push(parts, nm + '\n' + norm(body));
		}
	}
	return join('\n--\n', parts);
}

const cmd = ARGV[0];
if (cmd == 'prepare') {
	const opts = { skeleton: false, override: null };
	const pos = [];
	for (let i = 1; i < length(ARGV); i++) {
		if (ARGV[i] == '--skeleton')
			opts.skeleton = true;
		else if (ARGV[i] == '--override' && i + 1 < length(ARGV))
			opts.override = ARGV[++i];
		else
			push(pos, ARGV[i]);
	}
	if (length(pos) != 2)
		fail('Usage: config-helper.uc prepare [--skeleton] [--override file] <src> <dst>');
	cmdPrepare(pos[0], pos[1], opts);
} else if (cmd == 'can-hot-reload') {
	const a = length(ARGV) == 3 ? fs.readfile(ARGV[1]) : null;
	const b = a != null ? fs.readfile(ARGV[2]) : null;
	exit(a != null && b != null && restartSignature(a) == restartSignature(b) ? 0 : 1);
} else {
	fail('Usage: config-helper.uc <prepare|can-hot-reload> ...');
}
