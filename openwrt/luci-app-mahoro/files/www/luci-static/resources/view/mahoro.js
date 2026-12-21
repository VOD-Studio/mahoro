'use strict';
'require view';
'require rpc';
'require ui';

const status = rpc.declare({ object: 'mahoro', method: 'status' });
const change = method => rpc.declare({
	object: 'mahoro', method,
	params: ['enabled', 'intercept', 'clients', 'bypass']
});
const validate = change('validate');
const apply = change('apply');

return view.extend({
	load: () => status(),

	render: function(data) {
		if (!data.settings)
			throw new Error(data.message || _('Unable to read service settings'));

		const s = data.settings;
		const readonly = L.hasViewPermission() ? null : 'disabled';
		const enabled = E('input', { type: 'checkbox', id: 'mahoro-enabled', disabled: readonly });
		const intercept = E('input', { type: 'checkbox', id: 'mahoro-intercept', disabled: readonly });
		enabled.checked = s.enabled;
		intercept.checked = s.intercept;
		const clients = E('textarea', { id: 'mahoro-clients', rows: 4, disabled: readonly });
		const bypass = E('textarea', { id: 'mahoro-bypass', rows: 4, disabled: readonly });
		clients.value = s.clients.join('\n');
		bypass.value = s.bypass.join('\n');
		const health = E('strong', { id: 'mahoro-health' });
		const events = E('pre', { id: 'mahoro-events' });
		const update = current => {
			health.textContent = current.running ? _('Running') : _('Not ready');
			events.textContent = current.events;
		};
		update(data);

		const submit = async (method, success) => {
			const result = await method(enabled.checked, intercept.checked, clients.value, bypass.value);
			update(await status());
			const message = E('p');
			message.textContent = result.ok ? success : result.message;
			ui.addNotification(null, message, result.ok ? 'info' : 'error');
		};
		const button = (title, callback, disabled) => E('button', {
			'class': 'btn cbi-button-action', 'disabled': disabled,
			'click': ui.createHandlerFn(this, callback)
		}, title);
		const field = (label, input) => E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': input.id }, label),
			E('div', { 'class': 'cbi-value-field' }, [ input ])
		]);
		return E('div', {}, [
			E('h2', {}, _('Mahoro')),
			E('p', {}, [health, ' ', button(_('Refresh'), async () => update(await status()), null)]),
			E('p', {}, _('Without interception, only the local mixed proxy is enabled. Interception replaces it with a TCP redirect for selected LAN clients. DNS and private destinations are excluded.')),
			E('p', {}, _('Trusted LAN: %s (%s)').format(s.device, s.address)),
			field(_('Enable service'), enabled),
			field(_('Intercept selected IPv4 clients'), intercept),
			field(_('Client addresses (one per line)'), clients),
			field(_('Bypass addresses (takes priority)'), bypass),
			E('div', { 'class': 'cbi-page-actions' }, [
				button(_('Validate'), () => submit(validate, _('Validation passed')), readonly), ' ',
				button(_('Apply policy'), () => submit(apply, _('Policy applied')), readonly)
			]),
			E('h3', {}, _('Service events')),
			events
		]);
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
