#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import os
import sys
import time

import app_update
import secure_store

EVENT_GROUP = "EVENT"
LIVE_SCHEDULE = "LIVE NOW"
LIVE_FIELDS = {
    "isLive": True,
    "isFinished": False,
    "status": "LIVE",
    "schedule": LIVE_SCHEDULE,
}


def as_epoch(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        try:
            return int(float(value.strip()))
        except ValueError:
            return None
    return None


def is_event(channel):
    group = channel.get("groupTitle")
    return isinstance(group, str) and group.strip().upper() == EVENT_GROUP


def mark_live(channel):
    changed = False
    if channel.get("isLiveEvent") is not True:
        channel["isLiveEvent"] = True
        changed = True
    if channel.get("eventSchedule") != LIVE_SCHEDULE:
        channel["eventSchedule"] = LIVE_SCHEDULE
        changed = True

    info = channel.get("eventInfo")
    if isinstance(info, dict):
        for key, value in LIVE_FIELDS.items():
            if info.get(key) != value:
                info[key] = value
                changed = True
    return changed


def renumber(channels):
    order = 0
    changed = False
    for channel in channels:
        if not is_event(channel):
            continue
        order += 1
        if channel.get("order") != order:
            channel["order"] = order
            changed = True
    return changed, order


def apply_events(channels, now):
    kept = []
    removed = []
    went_live = []
    for channel in channels:
        if not is_event(channel):
            kept.append(channel)
            continue

        start = as_epoch(channel.get("eventStartTimeEpoch"))
        end = as_epoch(channel.get("eventEndTimeEpoch"))

        if end is not None and now >= end:
            removed.append(channel)
            continue

        if start is not None and end is not None and start <= now < end:
            if mark_live(channel):
                went_live.append(channel)
        kept.append(channel)

    order_changed, event_count = renumber(kept)
    return kept, removed, went_live, order_changed, event_count


def label(channel):
    return channel.get("id") or channel.get("name") or "?"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--playlist", default="channels")
    parser.add_argument("--now", type=int, help="override the current epoch (testing)")
    parser.add_argument("--dry-run", action="store_true", help="report without writing")
    args = parser.parse_args(argv)

    path = os.path.abspath(args.playlist)
    try:
        data = secure_store.read_playlist(path)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"cannot read {path}: {error}", file=sys.stderr)
        return 1

    channels = data.get("channels") if isinstance(data, dict) else None
    if not isinstance(channels, list):
        print(f"{path} has no channels list", file=sys.stderr)
        return 1

    now = args.now if args.now is not None else int(time.time())
    kept, removed, went_live, order_changed, event_count = apply_events(channels, now)

    meta = data.get("meta")
    total_changed = False
    if isinstance(meta, dict) and meta.get("total") != len(kept):
        meta["total"] = len(kept)
        total_changed = True

    try:
        custom_app_update = app_update.override()
        custom_desktop_update = app_update.override("DTV_DESKTOP_UPDATE_JSON")
    except ValueError as error:
        print(f"{error}", file=sys.stderr)
        return 1
    app_update_value = app_update.replacement(data.get("appUpdate"), custom_app_update)
    app_update_changed = app_update_value is not None
    desktop_update_value = app_update.replacement(data.get("desktopUpdate"), custom_desktop_update)
    desktop_update_changed = desktop_update_value is not None

    changed = bool(
        removed or went_live or order_changed or total_changed
        or app_update_changed or desktop_update_changed
    )

    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now))
    if changed and isinstance(meta, dict):
        meta["savedAt"] = stamp
        meta["savedAtMs"] = int(now * 1000)
    print(f"now={now} ({stamp}) events={event_count} live={len(went_live)} removed={len(removed)}")
    for channel in went_live:
        print(f"live: {label(channel)}")
    for channel in removed:
        print(f"expired: {label(channel)}")
    if order_changed:
        print("reordered: event channels renumbered from 1")
    if app_update_changed:
        print("appUpdate: custom override differs; updating")
    if desktop_update_changed:
        print("desktopUpdate: custom override differs; updating")
    if not changed:
        print("no changes")
    elif args.dry_run:
        print("dry run: file not written")
    else:
        data["channels"] = kept
        if app_update_changed:
            data["appUpdate"] = app_update_value
        if desktop_update_changed:
            data["desktopUpdate"] = desktop_update_value
        try:
            secure_store.write_playlist(path, data)
        except (OSError, ValueError, RuntimeError) as error:
            print(f"cannot write {path}: {error}", file=sys.stderr)
            return 1
        print(f"wrote {len(kept)} channels to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
