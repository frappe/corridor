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

	// The setup checklist: each step's state, and what to do about an open one.
	render_setup() {
		frappe
			.xcall("run_doc_method", { ...NETWORK, method: "get_setup" }, "GET")
			.then((steps) => this.show_setup(steps));
	}

	// Steps run in order: the first open one shows what to do, later ones wait. Hidden once all are done.
	show_setup(steps) {
		const frm = this.frm;
		// The hub's problem stays in view after setup too.
		const { problem } = steps.find((step) => step.key === "agent");
		frm.set_intro("");
		if (problem) frm.set_intro(__("The hub is {0}. See the VPN Server list.", [__(problem)]), "red");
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
			hub: !step.server
				? __("Create a VPN Server for the hub and run its enrollment command as root on the machine that runs this site.")
				: step.endpoints?.length
					? __("VPN Server {0} enrolled as the hub. Choose the public address that spokes and devices dial.", [step.server_label])
					: __("VPN Server {0} enrolled as the hub, but found no public address of its own, as behind NAT. Use Set as Hub, then set Hub Endpoint below to its public address with port 51820, and save.", [step.server_label]),
			agent: problem || __("Waiting for the hub's agent to report. Its first run follows enrollment within a minute."),
			entrance: __("The hub's agent serves Desk at {0}. From a VPN Device, open it and sign in.", [step.url]),
			vpn_only: __("Staff then reach Desk only over the VPN. Set VPN-Only Desk below and save."),
			guests: __("After a few days, read the guest log, then set Guest Requests below to Deny."),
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
					(email) => `${email} (${VPNNetworkForm.mail_state(message.mail[email])})`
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

	// Pending invitations with the state of their emails, to send again or cancel.
	render_invitations() {
		const frm = this.frm;
		frappe.xcall("run_doc_method", { ...NETWORK, method: "get_invitations" }, "GET").then((invitations) => {
			frm.toggle_display("invitations_section", invitations.length > 0);
			const wrapper = frm.get_field("invitations").$wrapper.empty();
			$(`<div class="mb-3 text-muted"></div>`)
				.text(__("{0} not accepted yet", [invitations.length]))
				.appendTo(wrapper);
			for (const invitation of invitations) {
				const row = $(`<div class="d-flex align-items-center mb-2">
					<div class="flex-grow-1"><div class="invite-email"></div><div class="invite-state small text-muted"></div></div>
				</div>`).appendTo(wrapper);
				row.find(".invite-email").text(invitation.email);
				row.find(".invite-state").text(VPNNetworkForm.mail_state(invitation));
				const button = (label, action) =>
					$(`<button class="btn btn-xs btn-default ml-2"></button>`).text(label).on("click", action).appendTo(row);
				button(__("Resend"), () =>
					frappe
						.xcall("run_doc_method", {
							...NETWORK,
							method: "resend_invitation",
							args: JSON.stringify({ invitation: invitation.name }),
						})
						.then((message) => {
							const state = `${invitation.email}: ${VPNNetworkForm.mail_state(message)}`;
							frappe.show_alert({ message: frappe.utils.escape_html(state) });
							this.render_invitations();
						})
				);
				button(__("Cancel"), () =>
					frappe.confirm(
						__("Cancel the invitation to {0}? Frappe tells them by email.", [frappe.utils.escape_html(invitation.email)]),
						() =>
							frappe
								.xcall("run_doc_method", {
									...NETWORK,
									method: "cancel_invitation",
									args: JSON.stringify({ invitation: invitation.name }),
								})
								.then(() => this.render_invitations())
					)
				);
			}
		});
	}

	// Frappe sends the invitation email at once, so this is its final state.
	static mail_state(mail) {
		if (!mail?.mail) return __("no email found");
		if (mail.mail === "Sent") return __("email sent");
		if (mail.mail === "Error") return __("email failed: {0}", [mail.mail_error || __("see the Email Queue")]);
		return __("email queued");
	}
}
