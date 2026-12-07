frappe.ui.form.on("VPN Server", {
	refresh(frm) {
		new VPNServerForm(frm).refresh();
	},
	before_save(frm) {
		frm.vpn_enroll = frm.is_new();
	},
	after_save(frm) {
		// The saved copy has no onload, which holds the command.
		if (frm.vpn_enroll) frm.reload_doc().then(() => new VPNServerForm(frm).show_enrollment());
		frm.vpn_enroll = false;
	},
});

class VPNServerForm {
	constructor(frm) {
		this.frm = frm;
		this.enrollment = frm.doc.__onload?.enrollment;
	}

	refresh() {
		const frm = this.frm;
		const enrollment = this.enrollment;
		frm.set_intro("");
		if (!frm.doc.enabled && !frm.is_new()) frm.set_intro(__("Disabled."), "orange");
		if (enrollment?.expired) {
			frm.set_intro(__("The enrollment window has closed. Use New Enrollment to open another."), "orange");
		} else if (enrollment?.error) {
			frm.set_intro(frappe.utils.escape_html(enrollment.error), "red");
		} else if (enrollment) {
			frm.set_intro(this.expiry(), "blue");
			frm.add_custom_button(__("Enrollment Command"), () => this.show_enrollment());
		}
		if (!frm.is_new() && frm.has_perm("write"))
			frm.add_custom_button(__("New Enrollment"), () =>
				frappe.confirm(
					__("Remove {0}'s key and token, and open a new enrollment window?", [frm.doc.label]),
					() =>
						frm
							.call("new_enrollment")
							.then(() => frm.reload_doc())
							.then(() => new VPNServerForm(frm).show_enrollment())
				)
			);
	}

	show_enrollment() {
		const command = this.enrollment?.command;
		if (!command) return;
		const dialog = new frappe.ui.Dialog({
			title: __("Enroll {0}", [this.frm.doc.label]),
			size: "large",
			fields: [
				{
					fieldname: "command",
					fieldtype: "HTML",
					options: `<p>${this.expiry()}</p>
						<pre class="small mb-0" style="white-space: pre-wrap; word-break: break-all"></pre>`,
				},
			],
			primary_action_label: __("Copy Command"),
			primary_action: () => frappe.utils.copy_to_clipboard(command),
		});
		// As text: set as HTML, the command showed its \n as a line break.
		dialog.fields_dict.command.$wrapper.find("pre").text(command);
		dialog.show();
	}

	expiry() {
		const expires = frappe.datetime.str_to_user(this.enrollment.expires);
		return this.enrollment.hub
			? __("The network has no hub yet, so this server enrolls as the hub. Run this as root on the machine that runs this site, before {0}. It works once.", [expires])
			: __("Run this as root on the server before {0}. It works once.", [expires]);
	}
}
