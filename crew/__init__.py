__all__ = ["full_scan"]


def __getattr__(name):
    if name == "full_scan":
        from crew.orchestrator import full_scan
        return full_scan
    raise AttributeError(name)
