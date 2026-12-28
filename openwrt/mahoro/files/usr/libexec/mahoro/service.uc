// All entry points hold the init script's lock. Never serialize the effective
// config, command output or parser exceptions to a browser or the system log.
import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const run = '/var/run/mahoro';
const tools = '/usr/libexec/mahoro';
const rpc = ARGV[0] == 'rpc';
const action = ARGV[rpc ? 1 : 0];
const uci = cursor();
const active = fs.readfile(run + '/active');
const next = active == 'a' ? 'b' : 'a';
const home = run + '/' + next;
let reason = 'Invalid service settings';

function execute(args, timeout) {
	return system(['/bin/sh', '-c', 'exec "$@" >/dev/null 2>&1', 'mahoro', ...args], timeout || 5000) == 0;
}

function event(message) {
	let lines = split(fs.readfile(run + '/events') || '', '\n');
	let now = localtime();
	push(lines, sprintf('%04d-%02d-%02d %02d:%02d:%02d  %s', now.year, now.mon,
		now.mday, now.hour, now.min, now.sec, message));
	fs.writefile(run + '/events', join('\n', slice(lines, -32)));
}

// Mahoro may start its controller even if an inbound failed to bind. Require
// both sockets to belong to this procd instance before sending it a token or
// switching any traffic. All supported OpenWrt targets are little-endian.
function listeners(pid, slot) {
	let inbound = fs.readfile(run + '/' + slot + '/listener');
	let tcp = fs.open('/proc/net/tcp', 'r');
	let controller, proxy, line;
	while ((line = tcp.read('line'))) {
		let fields = split(trim(line), /\s+/);
		if (fields[3] != '0A')
			continue;
		if (fields[1] == '0100007F:4A92')
			controller = `socket:[${fields[9]}]`;
		if (fields[1] == inbound)
			proxy = `socket:[${fields[9]}]`;
		if (controller && proxy)
			break;
	}
	tcp.close();
	if (!controller || !proxy)
		return false;

	// Walk descriptors only until both listeners are found. Don't collect
	// established connections in memory on every status request.
	let dir = fs.opendir(`/proc/${pid}/fd`), fd;
	if (!dir)
		return false;
	while ((fd = dir.read())) {
		let link = fs.readlink(`/proc/${pid}/fd/${fd}`);
		if (link == controller)
			controller = null;
		if (link == proxy)
			proxy = null;
		if (!controller && !proxy)
			break;
	}
	dir.close();
	return !controller && !proxy;
}

function health(slot) {
	if (!slot)
		return false;
	let instance = connect().call('service', 'list', { name: 'mahoro' })?.mahoro?.instances?.main;
	return !!(instance?.running && instance.command[0] == tools + '/core-' + slot &&
		listeners(instance.pid, slot) && execute([tools + '/probe', slot], 1000));
}

function launch(slot) {
	if (!execute([tools + '/supervise', slot]))
		return false;
	for (let i = 0; i < 40; i++) {
		sleep(100);
		if (health(slot))
			return true;
	}
	return false;
}

function discard(slot) {
	fs.unlink(tools + '/core-' + slot);
	execute(['rm', '-rf', run + '/' + slot]);
}

function address(ip) {
	assert(type(ip) == 'string');
	let octets = iptoarr(ip);
	assert(length(octets) == 4 && arrtoip(octets) == ip);
	assert(octets[0] == 10 || (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
		(octets[0] == 192 && octets[1] == 168));
	return ip;
}

function clients(value) {
	if (type(value) == 'string')
		value = split(trim(value), /[ ,\t\n]+/);
	assert(type(value) == 'array' && length(value) <= 256);
	return uniq(map(filter(value, ip => ip != ''), address));
}

function settings() {
	let base = uci.get_all('mahoro', 'main');
	assert(base['.type'] == 'service' && base.enabled in ['0', '1'] && base.intercept in ['0', '1']);
	let s = {
		enabled: base.enabled == '1', intercept: base.intercept == '1',
		clients: base.client || [], bypass: base.bypass || [],
		device: base.device, address: base.address
	};
	if (rpc && action != 'status') {
		let req = json(fs.stdin.read('all'));
		assert(type(req.enabled) == 'bool' && type(req.intercept) == 'bool');
		assert(type(req.clients) == 'string' && type(req.bypass) == 'string');
		s.enabled = req.enabled;
		s.intercept = req.intercept;
		s.clients = req.clients;
		s.bypass = req.bypass;
	}
	assert(type(s.device) == 'string' && match(s.device, /^[a-zA-Z0-9_.-]{1,15}$/));
	address(s.address);
	s.clients = clients(s.clients);
	s.bypass = clients(s.bypass);
	assert(!s.intercept || length(s.clients));
	return s;
}

function commit(s) {
	if (!rpc)
		return;
	reason = 'Unable to persist client settings';
	for (let key in ['enabled', 'intercept'])
		assert(uci.set('mahoro', 'main', key, s[key] ? '1' : '0'));
	for (let key, list in { client: s.clients, bypass: s.bypass }) {
		if (length(list))
			assert(uci.set('mahoro', 'main', key, list));
		else
			uci.delete('mahoro', 'main', key);
	}
	assert(uci.commit('mahoro'));
}

// Only replace our own table. No fw4 edits, DNS overrides, marks, routes,
// router-originated traffic, private destinations or implicit whole-LAN mode.
function owned(required) {
	if (!execute(['nft', 'list', 'table', 'inet', 'mahoro']))
		return false;
	if (execute(['nft', 'list', 'chain', 'inet', 'mahoro', 'mahoro_managed']))
		return true;
	reason = 'Reserved nft table is not owned by Mahoro';
	assert(!required);
	return false;
}

function rules(s) {
	let remove = owned(s.intercept) ? 'delete table inet mahoro\n' : '';
	if (!s.intercept)
		return remove;
	let exempt = length(s.bypass) ? `ip saddr { ${join(', ', s.bypass)} } return` : '';
	return remove + `table inet mahoro {
	chain mahoro_managed {
		type nat hook prerouting priority dstnat + 1; policy accept;
		iifname != "${s.device}" return
		ct status dnat return
		fib daddr type local return
		ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } return
		${exempt}
		ip saddr { ${join(', ', s.clients)} } tcp dport != 53 counter dnat ip to ${s.address}:17892
	}
	chain guard {
		type filter hook input priority filter - 1; policy accept;
		iifname "${s.device}" ct status dnat return
		ip daddr ${s.address} tcp dport 17892 drop
	}
}
`;
}

function prepare(s) {
	reason = 'Invalid policy.json or unsupported top-level option';
	let config = json(fs.readfile('/etc/mahoro/policy.json'));
	assert(type(config) == 'object');
	for (let key in config)
		assert(key in ['proxies', 'proxy-groups', 'rules', 'hosts', 'proxy-providers', 'rule-providers']);
	config['external-controller'] = '127.0.0.1:19090';
	config.secret = trim(fs.readfile('/proc/sys/kernel/random/uuid'));
	assert(length(config.secret) == 36);
	config['log-level'] = 'silent';
	config['allow-lan'] = s.intercept;
	if (s.intercept) {
		config['bind-address'] = s.address;
		config['redir-port'] = 17892;
	} else {
		config['mixed-port'] = 17890;
	}
	reason = 'Unable to stage configuration';
	discard(next);
	assert(fs.mkdir(home, 0700));
	assert(fs.writefile(home + '/config.json', sprintf('%J', config)));
	let ip = iptoarr(config['bind-address'] || '127.0.0.1');
	assert(fs.writefile(home + '/listener', sprintf('%02X%02X%02X%02X:%04X',
		ip[3], ip[2], ip[1], ip[0], config['redir-port'] || config['mixed-port'])));
	reason = 'Mahoro rejected the candidate configuration';
	assert(execute(['/usr/bin/mahoro', '-d', home, '-f', home + '/config.json', '-t'], 10000));
	let policy = rules(s);
	reason = 'Firewall validation failed';
	assert(fs.writefile(home + '/rules.nft', policy) != null);
	assert(!length(policy) || execute(['nft', '-c', '-f', home + '/rules.nft']));
	return length(policy);
}

function stop() {
	if (owned()) {
		reason = 'Unable to withdraw packet interception';
		assert(execute(['nft', 'delete', 'table', 'inet', 'mahoro']));
	}
	if (active) {
		reason = 'Unable to stop service';
		assert(execute([tools + '/supervise', 'stop']));
		fs.unlink(run + '/active');
	}
	discard('a');
	discard('b');
	event('Stopped');
}

function apply(s, firewall) {
	reason = 'Unable to retain executable for rollback';
	// Native package upgrades replace /usr/bin/mahoro. Keep the selected inode
	// alive without copying a second binary into the router's RAM filesystem.
	assert(execute(['ln', '/usr/bin/mahoro', tools + '/core-' + next]));
	assert(fs.writefile(run + '/candidate', next));
	let changed = false, published = false;
	try {
		reason = 'Candidate did not become ready';
		assert(launch(next));
		reason = 'Firewall activation failed';
		if (firewall) {
			assert(execute(['nft', '-f', home + '/rules.nft']));
			changed = true;
		}
		// Do not commit UCI until the active marker has been published. The
		// init lock keeps status and subsequent applies out until commit returns.
		reason = 'Unable to publish active service';
		assert(fs.rename(run + '/candidate', run + '/active'));
		published = true;
		commit(s);
	} catch (err) {
		let restored = active ? launch(active) : execute([tools + '/supervise', 'stop']);
		if (published) {
			let marker = active
				? fs.writefile(run + '/candidate', active) && fs.rename(run + '/candidate', run + '/active')
				: fs.unlink(run + '/active');
			restored = marker && restored;
		}
		if (changed) {
			if (owned())
				restored = execute(['nft', 'delete', 'table', 'inet', 'mahoro']) && restored;
			if (active) {
				let old = replace(fs.readfile(run + '/' + active + '/rules.nft'), /^delete table inet mahoro\n/, '');
				assert(fs.writefile(run + '/restore.nft', old) != null);
				restored = execute(['nft', '-f', run + '/restore.nft']) && restored;
			}
		}
		if (!restored)
			reason = 'Rollback failed; check procd and firewall state';
		die(reason);
	}
	if (active)
		discard(active);
	event('Applied; authenticated controller ready');
}

function main() {
	if (!rpc && action == 'stop') {
		stop();
		return;
	}
	if (action in ['status', 'running']) {
		let ready = health(active);
		if (!rpc) {
			if (action == 'status')
				print(ready ? 'running\n' : 'not running\n');
			exit(ready ? 0 : 1);
		}
		return { running: ready, settings: settings(), events: fs.readfile(run + '/events') || '' };
	}
	assert(rpc ? action in ['validate', 'apply'] : action in ['start', 'reload', 'restart', 'validate']);
	let s = settings();
	if (action != 'validate' && !s.enabled) {
		commit(s);
		stop();
		return;
	}
	let firewall = prepare(s);
	if (action == 'validate') {
		discard(next);
		event('Validation passed');
	} else {
		apply(s, firewall);
	}
}

try {
	let result = main();
	if (rpc)
		printf('%J\n', result || { ok: true });
} catch (err) {
	if (!(action in ['status', 'running', 'stop']))
		discard(next);
	event(reason);
	if (rpc)
		printf('%J\n', { ok: false, message: reason });
	else {
		warn(reason + '\n');
		exit(1);
	}
}
