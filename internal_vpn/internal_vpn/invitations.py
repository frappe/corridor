import frappe
from frappe import _
from frappe.query_builder import DocType
from frappe.utils import add_to_date, now_datetime

APP = "internal_vpn"


class Invitations:
    """Engineer invitations and the state of their emails. Frappe's User Invitation sends its email at
    once and keeps no link to it, so an email's state is that of the latest email to the address since
    the invitation went out. Managers have no permission on User Invitation itself: like Frappe's own
    invite API, these act for them after VPN Network's permission check, on this app's invitations only."""

    @staticmethod
    def get_pending() -> list[dict]:
        invitations = frappe.get_all(
            "User Invitation",
            filters={"app_name": APP, "status": "Pending"},
            fields=["name", "email", "invited_by", "email_sent_at"],
            order_by="creation desc",
            limit=50,
        )
        sent = [invitation.email_sent_at for invitation in invitations if invitation.email_sent_at]
        mail = Invitations.get_mail([invitation.email for invitation in invitations], min(sent, default=None))
        for invitation in invitations:
            invitation.update(mail.get(invitation.email, {}))
        return invitations

    @staticmethod
    def resend(name: str) -> dict:
        """A new link replaces the old one, which stops working."""
        invitation = Invitations.get_pending_invitation(name)
        since = now_datetime()
        invitation.send_invitation_mail()
        return Invitations.get_mail([invitation.email], since).get(invitation.email, {})

    @staticmethod
    def cancel(name: str):
        """Frappe tells the person by email."""
        invitation = Invitations.get_pending_invitation(name)
        invitation.flags.ignore_permissions = True
        invitation.cancel_invite()

    @staticmethod
    def get_pending_invitation(name: str):
        invitation = frappe.get_doc("User Invitation", name)
        if invitation.app_name != APP or invitation.status != "Pending":
            frappe.throw(_("This is not a pending invitation to the VPN"))
        return invitation

    @staticmethod
    def get_mail(emails: list[str], since=None) -> dict[str, dict]:
        """The latest email's state per address. Frappe indexes recipients by `modified` only."""
        if not emails:
            return {}
        queue, recipient = DocType("Email Queue"), DocType("Email Queue Recipient")
        since = add_to_date(since or now_datetime(), minutes=-1)
        rows = (
            frappe.qb.from_(recipient)
            .join(queue)
            .on(queue.name == recipient.parent)
            .select(recipient.recipient, queue.status, queue.error)
            .where(recipient.recipient.isin(emails) & (recipient.modified >= since))
            .orderby(queue.creation)
            .run(as_dict=True)
        )
        mail = {}
        for row in rows:  # the latest email wins
            error = (row.error or "").strip().splitlines()
            mail[row.recipient] = {"mail": row.status, "mail_error": error[-1] if error else None}
        return mail
