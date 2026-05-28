__all__ = ["build_scan_tasks"]


def __getattr__(name):
    if name == "build_scan_tasks":
        from tasks.scan_tasks import build_scan_tasks
        return build_scan_tasks
    raise AttributeError(name)
