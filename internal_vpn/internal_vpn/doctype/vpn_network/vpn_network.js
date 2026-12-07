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
		frm.set_intro("");
		if (frm.doc.hub)
			frappe.db.get_value("VPN Server", frm.doc.hub, "status").then(({ message }) => {
				if (["Failed", "Stale"].includes(message?.status))
					frm.set_intro(__("The hub is {0}. See the VPN Server list.", [__(message.status)]), "red");
			});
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

	show_setup(steps) {
		const frm = this.frm;
		const open = steps.filter((step) => !step.done).length;
		const wrapper = frm.get_field("setup").$wrapper.empty();
		$(`<div class="mb-3 text-muted"></div>`)
			.text(open ? __("{0} of {1} done", [steps.length - open, steps.length]) : __("Setup complete"))
			.appendTo(wrapper);
		for (const step of steps) {
			const row = $(`<div class="d-flex mb-3">
				<span class="mr-2 ${step.done ? "text-success" : "text-muted"}">${step.done ? "&#10003;" : "&#9675;"}</span>
				<div><div class="step-label ${step.done ? "text-muted" : "bold"}"></div>
				<div class="step-hint small text-muted"></div><div class="step-actions"></div></div>
			</div>`).appendTo(wrapper);
			row.find(".step-label").text(step.label);
			if (!step.done) this.add_next_step(step, row.find(".step-hint"), row.find(".step-actions"));
		}
		// Frappe folds collapsible sections on each refresh, except those the user opened.
		const section = frm.fields_dict.setup_section;
		section.expanded_by_user = open > 0;
		section.collapse(!open);
	}

	add_next_step(step, hint, actions) {
		const frm = this.frm;
		const button = (label, action) =>
			$(`<button class="btn btn-xs btn-default mr-2 mt-1"></button>`).text(label).on("click", action).appendTo(actions);
		const hints = {
			subnet: __("Set Subnet below and save."),
			hub: step.server
				? __("{0} enrolled as the hub. Choose the public address that spokes and devices dial.", [step.server_label])
				: __("Create a VPN Server for the hub and run its enrollment command as root on the machine that runs this site."),
			agent: __("Waiting for the hub's agent to apply. On the hub, check: systemctl status internal-vpn-update.timer"),
			wake: __("The hub's agent cannot see the app's wake file, so changes wait for its one-minute timer. See the hub's VPN Server."),
			host_name: __("Set host_name in the site config to this site's HTTPS address, so spokes can run their enrollment commands."),
			spoke: __("Create a VPN Server for a service and run its enrollment command on it."),
			device: __("Invite an engineer. They add a VPN Device and import its configuration."),
			entrance: __("Install the entrance file on the hub as /etc/nginx/conf.d/internal-vpn-desk.conf and reload nginx. This turns green once someone signs in over the VPN."),
			vpn_only: __("Once you reach Desk over the VPN, turn on VPN-Only Desk below."),
			guests: __("After a few days, read the guest log, then set Guest Requests below to Deny."),
		};
		hint.text(hints[step.key] || "");
		if (step.key === "hub" && !step.server)
			button(__("New VPN Server"), () => frappe.new_doc("VPN Server"));
		for (const endpoint of step.endpoints || [])
			button(__("Use {0}", [endpoint]), () => {
				frm.set_value({ hub: step.server, hub_endpoint: endpoint }).then(() => frm.save());
			});
		if (step.key === "spoke") button(__("New VPN Server"), () => frappe.new_doc("VPN Server"));
		if (step.key === "device") button(__("Invite Engineer"), () => this.invite_engineer());
		if (step.file) button(__("Show Entrance File"), () => this.show_file(__("VPN Desk Entrance"), step.file));
	}

	show_file(title, text) {
		const dialog = new frappe.ui.Dialog({
			title,
			size: "large",
			fields: [{ fieldname: "file", fieldtype: "HTML", options: `<pre class="small mb-0" style="white-space: pre-wrap"></pre>` }],
			primary_action_label: __("Copy"),
			primary_action: () => frappe.utils.copy_to_clipboard(text),
		});
		dialog.fields_dict.file.$wrapper.find("pre").text(text);
		dialog.show();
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
							frappe.show_alert({ message: __("{0}: {1}", [invitation.email, VPNNetworkForm.mail_state(message)]) });
							this.render_invitations();
						})
				);
				button(__("Cancel"), () =>
					frappe.confirm(__("Cancel the invitation to {0}? Frappe tells them by email.", [invitation.email]), () =>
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
