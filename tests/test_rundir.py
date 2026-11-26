import json
import os

import pytest

from libscanner.rundir import InvalidRun, load_run, write_lauf, write_pod
from rundir_helpers import DIGEST, event, inventory, make_run, observation, path_of, pod


def test_roundtrip_and_merge_across_pods(tmp_path):
    for name, count in (("web-1", 2), ("web-2", 3)):
        pod(tmp_path, name=name, events=[event("/lib64/libc.so.6", count=count)])
    write_lauf(str(tmp_path), "app=web", ["web-1", "web-2"])
    run = load_run(str(tmp_path))
    e = next(e for e in run.events if e["path"] == "/lib64/libc.so.6")
    assert e["count"] == 5 and len(run.pods) == 2
    assert run.image_digest == DIGEST
    assert run.window == ("2026-11-19T10:00:00Z", "2026-11-19T11:00:00Z")
    assert run.health["lines"] == 20


def test_merge_keeps_earliest_first_with_its_by(tmp_path):
    pod(tmp_path, name="web-1", events=[event("/x", first="2026-11-19T10:05:00Z", by="/b")])
    pod(tmp_path, name="web-2", events=[event("/x", first="2026-11-19T10:01:00Z", by="/a")])
    write_lauf(str(tmp_path), "s", ["web-1", "web-2"])
    (e,) = load_run(str(tmp_path)).events
    assert (e["first"], e["by"], e["count"]) == ("2026-11-19T10:01:00Z", "/a", 2)


def test_probe_events_are_merged_with_source(tmp_path):
    probe = observation([event("/lib64/libc.so.6", count=4, source="probe"),
                         event("/only/probe", source="probe")], source="probe")
    make_run(tmp_path, probes=[probe])
    run = load_run(str(tmp_path))
    libc = next(e for e in run.events if e["path"] == "/lib64/libc.so.6")
    assert libc["count"] == 6 and libc["source"] == "app"
    only = next(e for e in run.events if e["path"] == "/only/probe")
    assert only["source"] == "probe"
    assert run.exec_probes == [["sh", "-c", "x"]]


def test_inventory_is_merged_over_pods(tmp_path):
    a = {"type": "rpm", "name": "glibc", "version": "1", "source": "rpmdb", "files": ["/a"]}
    b = {"type": "rpm", "name": "curl", "version": "1", "source": "rpmdb", "files": ["/b"]}
    pod(tmp_path, name="web-1", inv=inventory([a], unreadable=["/root"],
                                              complete={"rpm": True, "pypi": True, "cargo": False}))
    pod(tmp_path, name="web-2", inv=inventory([a, b], unreadable=["/data"],
                                              complete={"rpm": True, "pypi": False, "cargo": False}))
    write_lauf(str(tmp_path), "s", ["web-2", "web-1"])
    inv = load_run(str(tmp_path)).inventory
    assert len(inv["packages"]) == 2
    assert inv["complete"] == {"cargo": False, "pypi": False, "rpm": True}
    assert inv["unreadable"] == ["/data", "/root"]


def _damage(tmp_path, damage):
    make_run(tmp_path)
    obs = path_of(tmp_path, "pods", "web-1", "beobachtet.json")
    inv = path_of(tmp_path, "pods", "web-1", "inventar.json")
    if damage == "delete_beobachtet":
        os.remove(obs)
    elif damage == "delete_inventar":
        os.remove(inv)
    elif damage == "truncate_beobachtet":
        with open(obs) as fh:
            text = fh.read()
        with open(obs, "w") as fh:
            fh.write(text[: len(text) // 2])
    elif damage == "empty_file":
        open(obs, "w").close()
    elif damage == "wrong_schema":
        data = json.load(open(inv))
        data["schema"] = 2
        json.dump(data, open(inv, "w"))
    elif damage == "missing_pod_dir":
        import shutil
        shutil.rmtree(path_of(tmp_path, "pods", "web-1"))
    elif damage == "delete_lauf_json":
        os.remove(path_of(tmp_path, "lauf.json"))
    elif damage == "not_an_object":
        json.dump([1], open(obs, "w"))
    elif damage == "no_events_key":
        data = json.load(open(obs))
        del data["events"]
        json.dump(data, open(obs, "w"))
    elif damage == "no_packages_key":
        data = json.load(open(inv))
        del data["packages"]
        json.dump(data, open(inv, "w"))
    elif damage == "no_digest":
        p = path_of(tmp_path, "pods", "web-1", "pod.json")
        data = json.load(open(p))
        del data["image_digest"]
        json.dump(data, open(p, "w"))
    elif damage == "delete_pod_json":
        os.remove(path_of(tmp_path, "pods", "web-1", "pod.json"))


@pytest.mark.parametrize("damage", [
    "delete_beobachtet", "delete_inventar", "truncate_beobachtet", "empty_file", "wrong_schema",
    "missing_pod_dir", "delete_lauf_json", "not_an_object", "no_events_key", "no_packages_key",
    "no_digest", "delete_pod_json"])
def test_damaged_run_is_invalid(tmp_path, damage):
    _damage(tmp_path, damage)
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert exc.value.problems


def test_empty_events_are_invalid(tmp_path):
    make_run(tmp_path, events=[])
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert "keine Ereignisse" in exc.value.problems[0]


def test_empty_probe_events_are_invalid(tmp_path):
    make_run(tmp_path, probes=[observation([], source="probe")])
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path))


def test_invalid_event_is_invalid(tmp_path):
    make_run(tmp_path, events=[{"path": "/x", "kind": "mmap", "count": 1}])
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path))


@pytest.mark.parametrize("field,value", [("unparsed", 1), ("unresolved", 1), ("pipe_broken", True)])
def test_unhealthy_trace_is_invalid(tmp_path, field, value):
    make_run(tmp_path, **{field: value})
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path))


def test_unhealthy_probe_is_invalid(tmp_path):
    make_run(tmp_path, probes=[observation([event("/x")], source="probe", unparsed=2)])
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path))


def test_missing_probe_file_is_invalid(tmp_path):
    make_run(tmp_path, exec_probes=[["sh", "-c", "x"]])  # pod.json names 1 probe, none written
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert "probe-0.json" in exc.value.problems[0]


def test_two_digests_need_selection(tmp_path):
    pod(tmp_path, name="web-1", digest="sha256:aaaa", events=[event("/a")])
    pod(tmp_path, name="web-2", digest="sha256:bbbb", events=[event("/b")])
    write_lauf(str(tmp_path), "s", ["web-1", "web-2"])
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path))
    run = load_run(str(tmp_path), image_digest="sha256:bbbb")
    assert [p["name"] for p in run.pods] == ["web-2"]
    assert [e["path"] for e in run.events] == ["/b"]
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path), image_digest="sha256:cccc")


def test_all_problems_are_reported(tmp_path):
    make_run(tmp_path, pods=("web-1", "web-2"))
    os.remove(path_of(tmp_path, "pods", "web-1", "beobachtet.json"))
    os.remove(path_of(tmp_path, "pods", "web-2", "inventar.json"))
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert len(exc.value.problems) == 2


def test_unsafe_pod_names_are_rejected(tmp_path):
    with pytest.raises(ValueError):
        write_lauf(str(tmp_path), "s", ["../x"])
    with pytest.raises(ValueError):
        write_pod(str(tmp_path), {"name": "a/b"}, {}, {}, [])
    make_run(tmp_path)
    data = json.load(open(path_of(tmp_path, "lauf.json")))
    data["pods"] = ["../../etc"]
    json.dump(data, open(path_of(tmp_path, "lauf.json"), "w"))
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path))


def test_empty_inventory_is_invalid(tmp_path):
    make_run(tmp_path, inv=inventory([]))
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert "keine Pakete" in exc.value.problems[0]


def test_lost_tail_is_invalid(tmp_path):
    make_run(tmp_path, lost_tail=True)
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert any("ohne abschließenden Schnappschuss" in p for p in exc.value.problems)


def test_lost_tail_in_probe_is_invalid(tmp_path):
    make_run(tmp_path, probes=[observation([event("/x")], source="probe", lost_tail=True)])
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert any("probe-0.json" in p and "Schnappschuss" in p for p in exc.value.problems)


def test_lost_tail_must_be_boolean(tmp_path):
    make_run(tmp_path, lost_tail="nein")
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path))


def test_missing_lost_tail_counts_as_false_and_restarts_are_summed(tmp_path):
    for name, restarts in (("web-1", 2), ("web-2", 1)):
        pod(tmp_path, name=name)
        p = path_of(tmp_path, "pods", name, "beobachtet.json")
        data = json.load(open(p))
        assert "lost_tail" not in data["health"]
        data["restarts"] = restarts
        json.dump(data, open(p, "w"))
    write_lauf(str(tmp_path), "s", ["web-1", "web-2"])
    run = load_run(str(tmp_path))
    assert run.health["lost_tail"] is False
    assert run.health["restarts"] == 3


def test_invalid_restarts_is_invalid(tmp_path):
    make_run(tmp_path)
    p = path_of(tmp_path, "pods", "web-1", "beobachtet.json")
    data = json.load(open(p))
    data["restarts"] = "zwei"
    json.dump(data, open(p, "w"))
    with pytest.raises(InvalidRun):
        load_run(str(tmp_path))


def test_lifecycle_hooks_are_collected_once_and_default_to_empty(tmp_path):
    pod(tmp_path, name="web-1", lifecycle_hooks=[["sh", "-c", "a"], ["/bin/stop"]])
    pod(tmp_path, name="web-2", lifecycle_hooks=[["/bin/stop"]])
    pod(tmp_path, name="web-3")  # older pod.json without the key
    write_lauf(str(tmp_path), "s", ["web-1", "web-2", "web-3"])
    assert load_run(str(tmp_path)).lifecycle_hooks == [["sh", "-c", "a"], ["/bin/stop"]]
    other = tmp_path / "other"
    make_run(other)
    assert load_run(str(other)).lifecycle_hooks == []


@pytest.mark.parametrize("hooks", ["sh -c x", [["ok"], "nope"], [[1]]])
def test_invalid_lifecycle_hooks_are_invalid(tmp_path, hooks):
    make_run(tmp_path, lifecycle_hooks=hooks)
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert any("lifecycle_hooks" in p for p in exc.value.problems)


def test_unscanned_is_merged_and_optional(tmp_path):
    pod(tmp_path, name="web-1", inv=inventory(unscanned=["/b", "/a"]))
    pod(tmp_path, name="web-2", inv=inventory(unscanned=["/a"]))
    pod(tmp_path, name="web-3")  # older inventory without the key
    write_lauf(str(tmp_path), "s", ["web-1", "web-2", "web-3"])
    assert load_run(str(tmp_path)).inventory["unscanned"] == ["/a", "/b"]


@pytest.mark.parametrize("value", ["/a", [1], None])
def test_invalid_unscanned_is_invalid(tmp_path, value):
    make_run(tmp_path, inv=inventory(unscanned=value))
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert any("unscanned" in p for p in exc.value.problems)


# --- identity of the inventory vs. the app ----------------------------------

from rundir_helpers import ident  # noqa: E402

MARKER = "<Inventar lief nicht mit den Rechten der App>"


def _ident_run(tmp_path, obs_ident, inv_ident, drop_obs=False, drop_inv=False):
    inv = inventory(ident=inv_ident)
    if drop_inv:
        del inv["ident"]
    pod(tmp_path, inv=inv, obs_extra={"ident": obs_ident})
    if drop_obs:
        import json as _json
        path = tmp_path / "pods" / "web-1" / "beobachtet.json"
        data = _json.loads(path.read_text())
        del data["ident"]
        path.write_text(_json.dumps(data))
    write_lauf(str(tmp_path), "s", ["web-1"])
    return load_run(str(tmp_path)).inventory


def _marked(inv):
    return MARKER in inv["unscanned"] and MARKER in inv["unreadable"]


def test_equal_ident_has_no_marker(tmp_path):
    inv = _ident_run(tmp_path, ident(), ident())
    assert MARKER not in inv["unscanned"] and MARKER not in inv["unreadable"]


def test_inventory_with_more_groups_covers_the_app(tmp_path):
    inv = _ident_run(tmp_path, ident(groups=[1000]), ident(groups=[1000, 7]))
    assert MARKER not in inv["unscanned"]


def test_app_group_missing_in_inventory_is_marked(tmp_path):
    assert _marked(_ident_run(tmp_path, ident(groups=[1000, 7]), ident(groups=[1000])))


def test_app_gid_counts_as_a_group(tmp_path):
    assert _marked(_ident_run(tmp_path, ident(gid=50, groups=[]), ident(gid=1000, groups=[1000])))


def test_different_uid_is_marked(tmp_path):
    assert _marked(_ident_run(tmp_path, ident(uid=1000), ident(uid=1001)))


def test_inventory_root_covers_everything(tmp_path):
    inv = _ident_run(tmp_path, ident(groups=[1000, 7]), ident(uid=0, gid=0, groups=[0]))
    assert MARKER not in inv["unscanned"] and MARKER not in inv["unreadable"]


def test_missing_ident_in_inventory_is_marked(tmp_path):
    assert _marked(_ident_run(tmp_path, ident(), None, drop_inv=True))


def test_missing_ident_in_observation_is_marked(tmp_path):
    assert _marked(_ident_run(tmp_path, ident(), ident(), drop_obs=True))


@pytest.mark.parametrize("bad", [
    "x", {"uid": "1", "gid": 1, "groups": []}, {"uid": 1, "gid": 1},
    {"uid": 1, "gid": True, "groups": []}, {"uid": 1, "gid": 1, "groups": [1, "2"]},
    {"uid": 1, "gid": 1, "groups": "1"}, None])
@pytest.mark.parametrize("where", ["inventar", "beobachtet"])
def test_malformed_ident_is_invalid(tmp_path, bad, where):
    if where == "inventar":
        make_run(tmp_path, inv=inventory(ident=bad))
    else:
        make_run(tmp_path, obs_extra={"ident": bad})
    with pytest.raises(InvalidRun) as exc:
        load_run(str(tmp_path))
    assert any("ident" in p for p in exc.value.problems)


def test_marker_once_for_two_pods(tmp_path):
    for name in ("web-1", "web-2"):
        pod(tmp_path, name=name, inv=inventory(ident=ident(uid=5)))
    write_lauf(str(tmp_path), "s", ["web-1", "web-2"])
    inv = load_run(str(tmp_path)).inventory
    assert inv["unscanned"].count(MARKER) == 1 and inv["unreadable"].count(MARKER) == 1


def test_marker_of_one_pod_survives_merge(tmp_path):
    pod(tmp_path, name="web-1")
    pod(tmp_path, name="web-2", inv=inventory(ident=ident(uid=5)))
    write_lauf(str(tmp_path), "s", ["web-1", "web-2"])
    assert _marked(load_run(str(tmp_path)).inventory)
