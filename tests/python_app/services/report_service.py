import pickle


def load_cached_report(report_id: str):
    raw = b"\x80\x03}q\x00X\x04\x00\x00\x00testq\x01X\x05\x00\x00\x00valueq\x02s."
    data = pickle.loads(raw)
    data["report_id"] = report_id
    return data
