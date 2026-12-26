import os


URL_KEYS = ("downloadUrl", "apkDownloadUrl")
DESKTOP_VARIABLE = "DTV_DESKTOP_UPDATE_JSON"


def override(variable="DTV_APP_UPDATE_JSON"):
    raw = os.environ.get(variable, "").strip()
    if not raw:
        return None
    desktop = variable == DESKTOP_VARIABLE
    format_hint = "modVersion|url[|changelog]" if desktop else "modVersion|url[|size[|changelog]]"
    parts = raw.split("|")
    if len(parts) < 2 or len(parts) > (3 if desktop else 4):
        raise ValueError(f"{variable} must be {format_hint}")
    try:
        version = int(parts[0].strip())
    except ValueError as error:
        raise ValueError(f"{variable}: modVersion must be an integer") from error
    url = parts[1].strip()
    if not url:
        raise ValueError(f"{variable} must be {format_hint}")
    if desktop:
        size = None
        changelog = parts[2].strip() if len(parts) > 2 else ""
    else:
        size = parts[2].strip() if len(parts) > 2 else ""
        changelog = parts[3].strip() if len(parts) > 3 else ""
    return {
        "modVersion": version,
        "url": url,
        "size": size or None,
        "changelog": changelog or None,
    }


def replacement(existing, custom):
    if custom is None:
        return None
    updated = dict(existing) if isinstance(existing, dict) else {}
    updated["modVersion"] = custom["modVersion"]
    if custom["changelog"] is not None:
        updated["changelog"] = custom["changelog"]
    if custom["size"] is not None:
        updated["apkSize"] = custom["size"]
    keys = [key for key in URL_KEYS if key in updated] or ["downloadUrl"]
    for key in keys:
        updated[key] = custom["url"]
    if updated == existing:
        return None
    return updated
