#!/usr/bin/env bash
# Helpers for the host-mode end-to-end tests. Source this file; do not run it.
#
# The app is the Wazuh agent of the Home Assistant OS device itself. To test that against a real
# Wazuh manager without a Home Assistant OS machine, a container stands in for the device ("the
# host"). It shares the host's process namespace, which is where Home Assistant puts an app that
# asks for host_pid, and has a file system, host name, network address, files and processes of its
# own, made to look like a Home Assistant OS device's and made different from the app's on purpose.
# The app container joins its network (what host_network does) and is pointed at its init
# (WAZUH_HA_HOST_PID, which in Home Assistant is always PID 1), so what the manager records about
# the agent can be compared with what the stand-in is and with what the app's own container is.
#
#   host_start NAME DATA-VOLUME [docker run options...]             start the stand-in device
#   python_program_start NAME COMMAND-LINE PACKAGE:VERSION...       start a stand-in for Core or the Supervisor
#   host_agent_start NAME DATA-VOLUME HOST [docker run options...]  start the app, in host mode
#   host_settle CONTAINER                                           wait out the agent's first restart
#   manager_agent_ip / manager_knows_agent_ip                       the address the manager has for an agent
#   host_inventory_ready                                            the host's inventory is in the agent's database
#   sca_checks / sca_result / sca_has_all_results ...               what the agent has of the app's SCA policy
#   check_equal / check_different DESCRIPTION ACTUAL EXPECTED       one assertion

HOST_IMAGE="${HOST_IMAGE:-debian:bookworm-slim}"
# What the stand-ins for Home Assistant Core and the Supervisor are made of: the official Python image, which keeps
# Python where Home Assistant's own containers (built on the same layout) do, in /usr/local.
PY_IMAGE="${PY_IMAGE:-python:3.14-slim}"
HOST_HOSTNAME="haos-e2e"
# Where a Home Assistant OS device keeps this app's /data.
HOST_DATA_PATH="/mnt/data/supervisor/addons/data/local_wazuh_agent"
# What a Home Assistant OS device calls itself (os-release), as the manager must see it. Used by the
# scenarios that source this file.
# shellcheck disable=SC2034
HOST_OS_NAME="Home Assistant OS"
# shellcheck disable=SC2034
HOST_OS_VERSION="17.0"

# host_start NAME DATA-VOLUME [docker run options...]
# The stand-in device. It has the app's data volume where the host keeps it, and:
#   * /etc/os-release of Home Assistant OS, an sshd_config, root's SSH keys and a boot partition
#   * mount propagation "shared", as systemd leaves a real host's, which the app has to cope with
#   * a systemctl that records every call and fails, like a host with no wazuh-agent service
#   * the Docker socket's place (/run/docker.sock, mode 0660 as Home Assistant OS creates it), as a plain file
#   * a process listening on port 4242, for the inventory to find
host_start() {
    local name="$1" volume="$2"
    shift 2
    docker rm -f "${name}" > /dev/null 2>&1 || true
    docker run -d --name "${name}" --hostname "${HOST_HOSTNAME}" --network "${E2E_NET}" --pid=host \
        --cap-add SYS_ADMIN --security-opt apparmor=unconfined -v "${volume}:${HOST_DATA_PATH}" "$@" "${HOST_IMAGE}" bash -c '
        mount --make-rshared /
        mkdir -p /etc/ssh /root/.ssh /mnt/boot /mnt/data/supervisor/addons/local /run/systemd/system
        printf "%s\n" "NAME=\"Home Assistant OS\"" "VERSION=\"17.0\"" "ID=haos" "VERSION_ID=\"17.0\"" \
            "PRETTY_NAME=\"Home Assistant OS 17.0\"" > /etc/os-release
        echo "PermitRootLogin no" > /etc/ssh/sshd_config
        echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIe2e000000000000000000000000000000000000 e2e" > /root/.ssh/authorized_keys
        [ -z "${HOST_MACHINE_ID:-}" ] || echo "${HOST_MACHINE_ID}" > /etc/machine-id
        printf "#!/bin/sh\necho \"\$*\" >> /tmp/systemctl.log\nexit 5\n" > /usr/bin/systemctl
        chmod +x /usr/bin/systemctl
        touch /run/docker.sock
        chmod 660 /run/docker.sock
        perl -MIO::Socket::INET -e "my \$socket = IO::Socket::INET->new(Listen => 5, LocalPort => 4242, ReuseAddr => 1) or die; sleep" &
        touch /tmp/host-ready
        exec sleep infinity' > /dev/null
    track_container "${name}"
    wait_for 60 "the stand-in host is ready" docker exec "${name}" test -f /tmp/host-ready
    return
}

# python_program_start NAME COMMAND-LINE PACKAGE:VERSION...
# A stand-in for one of Home Assistant's Python programs, with the command line it really has (the arguments to
# python3, which docker run does not mangle: "-P -m homeassistant --config /config" is Core's since 2026.9, and
# "-m supervisor" the Supervisor's) and the Python packages it holds, where the Python image keeps them. The
# module it runs is a stub that sleeps. It shares the host's process namespace, as every container's processes
# are visible there on a real device.
python_program_start() {
    local name="$1" command="$2"
    shift 2
    docker rm -f "${name}" > /dev/null 2>&1 || true
    docker run -d --name "${name}" --network "${E2E_NET}" --pid=host "${PY_IMAGE}" bash -c '
        command="$1"
        shift
        module="${command#*-m }"
        module="${module%% *}"
        site="$(python3 -c "import sysconfig; print(sysconfig.get_paths()[\"purelib\"])")"
        mkdir -p "${site}/${module}"
        : > "${site}/${module}/__init__.py"
        printf "import time\ntime.sleep(10**9)\n" > "${site}/${module}/__main__.py"
        for package in "$@"; do
            dist="${site}/${package%%:*}-${package##*:}.dist-info"
            mkdir -p "${dist}"
            printf "Name: %s\nVersion: %s\n" "${package%%:*}" "${package##*:}" > "${dist}/METADATA"
        done
        # shellcheck disable=SC2086  # the command line is meant to be split into its arguments
        exec python3 ${command}' _ "${command}" "$@" > /dev/null
    track_container "${name}"
    return 0
}

# host_agent_start NAME DATA-VOLUME HOST [docker run options...]
# The app, started the way Home Assistant starts it with host_network, host_pid, host_uts and the
# SYS_ADMIN and SYS_PTRACE capabilities, and Protection mode off: in the stand-in's network, in the
# host's process namespace, under Docker's init, with seccomp off (the Supervisor turns it off for
# every app) and AppArmor off unless a profile is named in the options.
host_agent_start() {
    local name="$1" volume="$2" host="$3" pid arg apparmor=(--security-opt apparmor=unconfined)
    shift 3
    # Docker's own AppArmor profile (docker-default, which Ubuntu applies to every container) denies mount
    # even to a container with SYS_ADMIN. Home Assistant never runs an app under it: it uses the app's
    # profile, or none. So the app runs unconfined here unless the caller names the profile to run under.
    for arg in "$@"; do
        [[ "${arg}" == apparmor=* ]] && apparmor=()
    done
    pid="$(docker inspect -f '{{.State.Pid}}' "${host}")"
    docker rm -f "${name}" > /dev/null 2>&1 || true
    docker run -d --init --name "${name}" --network "container:${host}" --pid=host \
        --cap-add SYS_ADMIN --cap-add SYS_PTRACE --security-opt seccomp=unconfined "${apparmor[@]}" \
        -e "WAZUH_HA_HOST_PID=${pid}" -e WAZUH_UI_ALLOW=0.0.0.0/0 \
        -v "${volume}:/data" "$@" "${IMAGE}" > /dev/null
    track_container "${name}"
    return 0
}

# host_settle CONTAINER: agent_settle, and real-time file integrity monitoring running
host_settle() {
    local c="$1"
    agent_settle "${c}"
    wait_for 60 "real-time file integrity monitoring runs" \
        container_log_has "${c}" "Real-time file integrity monitoring started"
    return 0
}

# sca_checks CONTAINER -> "ID RESULT" of every check of the app's policy, as the agent has them (the manager keeps
# them in the indexer, which these tests do not run): passed, failed or "not applicable"
sca_checks() {
    local c="$1"
    agent_db "${c}" sca/db/sca.db "SELECT id, lower(result) FROM sca_check WHERE policy_id = 'home_assistant_os' ORDER BY id" | tr '|' ' '
    return 0
}

# sca_result CONTAINER CHECK-ID -> the agent's result for that check
sca_result() {
    local c="$1" check="$2"
    sca_checks "${c}" | awk -v check="${check}" '$1 == check {print $2}'
    return 0
}

# sca_has_all_results CONTAINER: all 8 checks were run, none left "not applicable" (a predicate for wait_for)
sca_has_all_results() {
    local c="$1"
    [[ "$(sca_checks "${c}" | grep -cE ' (passed|failed)$')" -eq 8 ]]
    return
}

# manager_agent_ip NAME -> the address the manager has recorded for the agent ("null" until it has one)
manager_agent_ip() {
    local name="$1"
    manager_item "${name}" '.ip'
    return
}

# manager_knows_agent_ip NAME: the manager has an address for the agent (a predicate for wait_for). The agent tells it
# the address in its first messages; the one it enrolled from may be recorded first.
manager_knows_agent_ip() {
    local ip
    ip="$(manager_agent_ip "$1")"
    [[ -n "${ip}" && "${ip}" != null && "${ip}" != any ]]
    return
}

# host_inventory_ready CONTAINER: all the host fields asserted by scenario_host are in the agent's inventory
host_inventory_ready() {
    local c="$1" accounts
    [[ "$(agent_db "${c}" syscollector/db/local.db "SELECT hostname FROM dbsync_osinfo")" == "${HOST_HOSTNAME}" ]] || return 1
    [[ "$(agent_db "${c}" syscollector/db/local.db "SELECT count(*) FROM dbsync_processes WHERE name = 'perl'")" -ge 1 ]] || return 1
    [[ "$(agent_db "${c}" syscollector/db/local.db "SELECT count(*) FROM dbsync_processes WHERE name LIKE 'wazuh-manager%'")" -ge 1 ]] || return 1
    [[ "$(agent_db "${c}" syscollector/db/local.db "SELECT process_name FROM dbsync_ports WHERE source_port = 4242 AND process_name = 'perl' LIMIT 1")" == perl ]] || return 1
    accounts=" $(agent_db "${c}" syscollector/db/local.db "SELECT user_name FROM dbsync_users" | tr '\n' ' ')"
    [[ "${accounts}" == *" root "* && "${accounts}" == *" wazuh "* ]]
    return
}

# agent_events_settled CONTAINER SECONDS: the agent has produced no event for that long (a predicate for wait_for, which
# calls it every two seconds: it waits inside, so give wait_for a timeout longer than SECONDS)
agent_events_settled() {
    local c="$1" seconds="$2" before
    before="$(agent_events "${c}")"
    sleep "${seconds}"
    [[ "$(agent_events "${c}")" == "${before}" ]]
    return
}

# fim_event_after CONTAINER DESCRIPTION COMMAND...: the agent produced an event for the change that COMMAND makes to
# a monitored file. The agent keeps what it knows about files in a database that it commits only when it synchronizes
# with the manager, which a manager without an indexer never completes, so the proof is the event itself: it is the
# only thing the agent produces after a quiet spell, and the one the manager gets.
fim_event_after() {
    local c="$1" description="$2" before
    shift 2
    wait_for 90 "the agent has no more events to send" agent_events_settled "${c}" 8 || info "the agent was still producing events"
    before="$(agent_events "${c}")"
    "$@"
    if wait_for 90 "an event for ${description}" agent_events_reach "${c}" "$((before + 1))"; then
        pass "the agent saw ${description}"
    else
        fail "the agent saw ${description}"
        fim_diagnostics "${c}"
    fi
    return 0
}

check_equal() {
    local description="$1" actual="$2" expected="$3"
    if [[ "${actual}" == "${expected}" ]]; then
        pass "${description}"
    else
        fail "${description} (expected '${expected}', got '${actual}')"
    fi
    return 0
}

check_different() {
    local description="$1" actual="$2" other="$3"
    if [[ -n "${actual}" && "${actual}" != "null" && "${actual}" != "${other}" ]]; then
        pass "${description}"
    else
        fail "${description} (got '${actual}', which must be set and differ from '${other}')"
    fi
    return 0
}

# apparmor_available -> succeeds when AppArmor is enforced on this machine and profiles can be loaded
# (GitHub's Ubuntu runners; not a development machine whose kernel has it switched off).
apparmor_available() {
    [[ "$(cat /sys/module/apparmor/parameters/enabled 2> /dev/null)" == Y ]] \
        && command -v apparmor_parser > /dev/null && sudo -n true 2> /dev/null
    return
}

# apparmor_log PROFILE -> the lines in which that profile was denied something. Where the kernel
# writes them depends on the machine: the kernel's ring buffer, the journal (systemd's journald takes over
# auditing when it starts, so on Ubuntu they are only there), or auditd's own file.
apparmor_log() {
    local profile="$1"
    {
        sudo -n dmesg 2> /dev/null
        sudo -n journalctl -b --no-pager -q -o cat _TRANSPORT=audit _TRANSPORT=kernel 2> /dev/null
        sudo -n cat /var/log/audit/audit.log 2> /dev/null
    } | grep "apparmor=\"DENIED\".*profile=\"${profile}\"" || true
    return 0
}

# apparmor_denials PROFILE -> how many denials that is. The same record is in the ring buffer and in
# the journal, so they are counted by their audit serial, "audit(<time>:<serial>)", once each.
apparmor_denials() {
    local profile="$1" serials
    serials="$(apparmor_log "${profile}" | grep -o 'audit([0-9.]*:[0-9]*)' | sort -u || true)"
    if [[ -z "${serials}" ]]; then
        echo 0
    else
        wc -l <<< "${serials}"
    fi
    return 0
}

# apparmor_sample -> what the machine's logs say about AppArmor at all, for when a check fails
apparmor_sample() {
    {
        sudo -n dmesg 2> /dev/null
        sudo -n journalctl -b --no-pager -q -o cat _TRANSPORT=audit _TRANSPORT=kernel 2> /dev/null
    } | grep -i apparmor | tail -n 6 | sed 's/^/    | /' || true
    return 0
}
