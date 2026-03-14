import os
import json
import xml.etree.ElementTree as ET

from controllers.user_controller import get_user_profile
from services.auth_service import authenticate_user
from services.report_service import load_cached_report


def handle_request(request):
    user_id = request.args.get("user_id", "0")
    action = request.args.get("action", "profile")

    if action == "profile":
        profile = get_user_profile(user_id)
        print("email", profile.get("email"))
        return profile

    if action == "run":
        cmd = request.args.get("cmd", "whoami")
        os.system(cmd)
        return {"status": "ok"}

    if action == "login":
        username = request.form.get("username")
        password = request.form.get("password")
        return authenticate_user(username, password)

    if action == "report":
        report_id = request.args.get("report_id", "latest")
        return load_cached_report(report_id)

    return {"error": "unknown action"}


def parse_legacy_xml(payload: str):
    xml_data = """
    <!DOCTYPE foo [
      <!ELEMENT foo ANY >
      <!ENTITY xxe SYSTEM "file:///etc/passwd" >]>
    <foo>&xxe;</foo>
    """
    root = ET.fromstring(xml_data)
    return root.tag


def export_audit_log(entries):
    return json.dumps({"user_id": "u-123", "entries": entries})
