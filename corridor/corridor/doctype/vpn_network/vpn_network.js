frappe.ui.form.on("VPN Network", {
	refresh(frm) {
		new VPNNetworkForm(frm).refresh();
	},
});

// A saved or called copy of the form has no onload, so the sections fetch their own data.
const NETWORK = { dt: "VPN Network", dn: "VPN Network" };

class VPNNetworkForm {
	constructor(frm) {
		this.frm = frm;
	}

	refresh() {
		const frm = this.frm;
		frappe.realtime.off("corridor_hub_reported");
		frappe.realtime.on("corridor_hub_reported", () => this.render_setup());
		frm.set_query("hub", () => ({ filters: { enabled: 1 } }));
		this.render_setup();
		this.render_invitations();

		frm.add_custom_button(__("Invite Engineer"), () => this.invite_engineer());
		frm.add_custom_button(__("Servers"), () => frappe.set_route("List", "VPN Server"));
	}

	render_setup() {
		frappe
			.xcall("run_doc_method", { ...NETWORK, method: "get_setup" }, "GET")
			.then((steps) => this.show_setup(steps));
	}

	show_setup(steps) {
		const frm = this.frm;
		const { problem } = steps.find((step) => step.key === "agent");
		const { certificate_problem } = steps.find((step) => step.key === "entrance");
		const warnings = [];
		if (problem) warnings.push(__("The hub is {0}. See the VPN Server list.", [__(problem)]));
		if (certificate_problem) warnings.push(frappe.utils.escape_html(certificate_problem));
		frm.set_intro("");
		if (warnings.length) frm.set_intro(warnings.join("<br>"), "red");
		const current = steps.find((step) => !step.done);
		frm.toggle_display("setup_section", Boolean(current));
		const wrapper = frm.get_field("setup").$wrapper.empty();
		if (!current) return;
		const done = steps.filter((step) => step.done).length;
		$(`<div class="mb-3 text-muted"></div>`).text(__("{0} of {1} done", [done, steps.length])).appendTo(wrapper);
		for (const step of steps) {
			const now = step === current;
			const row = $(`<div class="d-flex mb-3">
				<span class="mr-2 ${step.done ? "text-success" : "text-muted"}">${step.done ? "&#10003;" : "&#9675;"}</span>
				<div><div class="step-label ${now ? "bold" : "text-muted"}"></div>
				<div class="step-hint small"></div><div class="step-actions"></div></div>
			</div>`).appendTo(wrapper);
			row.find(".step-label").text(step.label);
			if (now) this.add_next_step(step, row.find(".step-hint"), row.find(".step-actions"));
		}
	}

	add_next_step(step, hint, actions) {
		const frm = this.frm;
		const button = (label, action) =>
			$(`<button class="btn btn-xs btn-default mr-2 mt-1"></button>`).text(label).on("click", action).appendTo(actions);
		const problem = step.key === "agent" && this.get_hub_problem(step);
		const hints = {
			subnet: __("Set Subnet below and save."),
			hub: VPNNetworkForm.get_hub_hint(step),
			agent: problem || __("Waiting for the hub's agent to report. Its first run follows enrollment within a minute."),
			entrance: __("The hub's agent serves Desk at {0}. From a VPN Device, open it and sign in.", [step.url]),
			vpn_only: frm.doc.vpn_only_desk
				? __("Read the staff log. When it shows only what you expect, clear Log Only and save. That signs staff out.")
				: __("Select VPN-Only Desk and Log Only together, then save. Staff keep their access and requests are logged."),
			guests: __("On a site with public pages, set Guest Requests below to Off. Otherwise read the guest log, then set it to Deny."),
		};
		hint.text(hints[step.key]).addClass(problem ? "text-danger" : "text-muted");
		if (step.key === "hub" && !step.server)
			button(__("New VPN Server"), () => frappe.new_doc("VPN Server"));
		if (step.key === "hub" && step.server && !step.endpoints?.length)
			button(__("Set as Hub"), () => frm.set_value("hub", step.server).then(() => frm.scroll_to_field("hub_endpoint")));
		for (const endpoint of step.endpoints || [])
			button(__("Use {0}", [endpoint]), () => {
				frm.set_value({ hub: step.server, hub_endpoint: endpoint }).then(() => frm.save());
			});
		if (step.key === "agent") button(__("Open Hub"), () => frappe.set_route("Form", "VPN Server", step.server));
		if (step.key === "entrance") button(__("Invite Engineer"), () => this.invite_engineer());
	}

	static get_hub_hint(step) {
		if (!step.server)
			return __("Create a VPN Server for the hub and run its enrollment command as root on the machine that runs this site.");
		if (step.endpoints?.length)
			return __("VPN Server {0} enrolled as the hub. Choose the public address that spokes and devices dial.", [step.server_label]);
		return __("VPN Server {0} enrolled as the hub, but found no public address of its own, as behind NAT. Use Set as Hub, then set Hub Endpoint below to its public address with port 51820, and save.", [step.server_label]);
	}

	get_hub_problem(step) {
		if (step.problem) return __("The hub is {0}. Open it to see why.", [__(step.problem)]);
		if (step.wake_missing)
			return __("The hub's agent cannot see the app's wake file, so changes wait for its one-minute timer. Open the hub to see why.");
	}

	invite_engineer() {
		const dialog = new frappe.ui.Dialog({
			title: __("Invite Engineer"),
			// Enter adds an address; only the button sends.
			no_submit_on_enter: true,
			fields: [
				{
					fieldname: "emails",
					label: __("Emails"),
					fieldtype: "MultiSelectPills",
					description: __("Type an address and press Enter. Invitations give the VPN Engineer role."),
					get_data: (text) => (text.trim() ? [text.trim()] : []),
				},
			],
			primary_action_label: __("Invite"),
			primary_action: ({ emails }) => this.invite(dialog, emails || []),
		});
		dialog.show();
	}

	invite(dialog, emails) {
		this.frm.call({
			doc: this.frm.doc,
			method: "invite_engineers",
			args: { emails: emails.join(", ") },
			freeze: true,
			callback: ({ message }) => {
				dialog.hide();
				const invited = message.invited_emails.map(
					(email) => `${email} (${VPNNetworkForm.get_mail_state(message.mail[email])})`
				);
				frappe.msgprint(
					[
						[__("Invited"), invited],
						[__("Already invited"), message.pending_invite_emails],
						[__("Already accepted"), message.accepted_invite_emails],
						[__("Disabled users"), message.disabled_user_emails],
					]
						.filter(([, emails]) => emails.length)
						.map(([label, emails]) => `${label}: ${frappe.utils.escape_html(emails.join(", "))}`)
						.join("<br>"),
					__("Invite Engineer")
				);
				this.render_invitations();
			},
		});
	}

	render_invitations() {
		const frm = this.frm;
		frappe.xcall("run_doc_method", { ...NETWORK, method: "get_invitations" }, "GET").then(({ invitations, total }) => {
			frm.toggle_display("invitations_section", total > 0);
			const wrapper = frm.get_field("invitations").$wrapper.empty();
			const summary =
				total > invitations.length
					? __("{0} not accepted yet. The latest {1} are shown.", [total, invitations.length])
					: __("{0} not accepted yet", [total]);
			$(`<div class="mb-3 text-muted"></div>`).text(summary).appendTo(wrapper);
			for (const invitation of invitations) this.add_invitation(wrapper, invitation);
		});
	}

	add_invitation(wrapper, invitation) {
		const row = $(`<div class="d-flex align-items-center mb-2">
			<div class="flex-grow-1"><div class="invite-email"></div><div class="invite-state small text-muted"></div></div>
		</div>`).appendTo(wrapper);
		row.find(".invite-email").text(invitation.email);
		row.find(".invite-state").text(VPNNetworkForm.get_mail_state(invitation));
		const button = (label, action) =>
			$(`<button class="btn btn-xs btn-default ml-2"></button>`).text(label).on("click", action).appendTo(row);
		const call = (method) =>
			frappe.xcall("run_doc_method", { ...NETWORK, method, args: JSON.stringify({ invitation: invitation.name }) });
		button(__("Resend"), () =>
			call("resend_invitation").then((message) => {
				const state = `${invitation.email}: ${VPNNetworkForm.get_mail_state(message)}`;
				frappe.show_alert({ message: frappe.utils.escape_html(state) });
				this.render_invitations();
			})
		);
		button(__("Cancel"), () =>
			frappe.confirm(
				__("Cancel the invitation to {0}? Frappe tells them by email.", [frappe.utils.escape_html(invitation.email)]),
				() => call("cancel_invitation").then(() => this.render_invitations())
			)
		);
	}

	static get_mail_state(mail) {
		if (!mail?.mail) return __("no email found");
		if (mail.mail === "Sent") return __("latest email to this address sent");
		if (mail.mail === "Error")
			return __("latest email to this address failed: {0}", [mail.mail_error || __("see the Email Queue")]);
		return __("latest email to this address: {0}", [__(mail.mail)]);
	}
}
