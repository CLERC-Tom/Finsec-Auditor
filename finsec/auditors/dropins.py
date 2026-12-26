from finsec.auditors.host import Absent, Host


def layered(host: Host, directories: tuple[str, ...], suffix: str = ".conf") -> list[str]:
    chosen = {}
    for directory in reversed(directories):
        try:
            names = host.listdir(directory)
        except Absent:
            continue
        for name in names:
            if name.endswith(suffix):
                chosen[name] = f"{directory}/{name}"
    return [chosen[name] for name in sorted(chosen)]
