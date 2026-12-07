def handle_tool_call(call, session):
    name = call.tool
    if name.startswith("get_") or name.startswith("list_"):
        return run(call)
    if name == "send_email" and session.approved:
        return mailer.send(call.args)
    if name in ("delete_file", "drop_table"):
        raise Denied("destructive")
    return ask_user(call)

def run(call):
    return tools.invoke(call.tool, call.args)
