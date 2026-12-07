frappe.ui.form.on("VPN Network", {
	refresh(frm) {
		new VPNNetworkForm(frm).refresh();
	},
});

class VPNNetworkForm {
	constructor(frm) {
		this.frm = frm;
	}

	refresh() {
		const frm = this.frm;
		frm.set_intro("");
		if (!frm.doc.subnet) frm.set_intro(__("Set the subnet before adding servers and devices."), "orange");
		else if (!frm.doc.hub) frm.set_intro(__("Set the hub before hosts and devices can connect."), "orange");
		else
			frappe.db.get_value("VPN Server", frm.doc.hub, ["status", "wake_missing"]).then(({ message }) => {
				if (["Failed", "Stale"].includes(message?.status))
					frm.set_intro(__("The hub is {0}. See the VPN Server list.", [__(message.status)]), "red");
				else if (message?.wake_missing)
					frm.set_intro(__("Changes reach the hub only on its one-minute timer: its agent cannot see the app's wake file. See the hub's VPN Server."), "orange");
			});
		frm.set_query("hub", () => ({ filters: { enabled: 1 } }));

		frm.add_custom_button(__("Invite Engineer"), () => this.invite_engineer());
		frm.add_custom_button(__("Servers"), () => frappe.set_route("List", "VPN Server"));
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
				frappe.msgprint(
					[
						[__("Invited"), message.invited_emails],
						[__("Already invited"), message.pending_invite_emails],
						[__("Already accepted"), message.accepted_invite_emails],
						[__("Disabled users"), message.disabled_user_emails],
					]
						.filter(([, emails]) => emails.length)
						.map(([label, emails]) => `${label}: ${frappe.utils.escape_html(emails.join(", "))}`)
						.join("<br>"),
					__("Invite Engineer")
				);
			},
		});
	}
}
