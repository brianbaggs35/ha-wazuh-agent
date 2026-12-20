#!/usr/bin/env bash
# Shared helpers for the end-to-end tests. Source this file; do not run it.
#
# The tests run the app image against a real Wazuh manager (the official
# wazuh/wazuh-manager image), so what they prove is what a user gets: the agent
# enrolls, stays connected, keeps its identity, and its data reaches the manager.
#
# Style: every function names its arguments and ends with an explicit `return`
# (a bare `return` passes on the status of the last command), which is what the
# SonarQube shell rules ask for.

E2E_ID="${E2E_ID:-$$}"
E2E_NET="e2e-net-${E2E_ID}"
MANAGER_VERSION="${MANAGER_VERSION:-5.0.0}"
MANAGER="e2e-manager-${E2E_ID}"
IMAGE="${IMAGE:-ha-wazuh-agent:test}"

E2E_CONTAINERS=()
E2E_VOLUMES=()
PASSED=0
FAILED=0

log() {
    printf '\n\033[1m==> %s\033[0m\n' "$*"
    return 0
}
info() {
    printf '    %s\n' "$*"
    return 0
}
pass() {
    PASSED=$((PASSED + 1))
    printf '    \033[32mPASS\033[0m %s\n' "$*"
    return 0
}
fail() {
    FAILED=$((FAILED + 1))
    printf '    \033[31mFAIL\033[0m %s\n' "$*"
    return 0
}

track_container() {
    local name="$1"
    E2E_CONTAINERS+=("${name}")
    return 0
}
track_volume() {
    local name="$1"
    E2E_VOLUMES+=("${name}")
    return 0
}

cleanup() {
    local c v
    for c in "${E2E_CONTAINERS[@]}"; do docker rm -f "${c}" > /dev/null 2>&1 || true; done
    for v in "${E2E_VOLUMES[@]}"; do docker volume rm -f "${v}" > /dev/null 2>&1 || true; done
    docker network rm "${E2E_NET}" > /dev/null 2>&1 || true
    return 0
}

# release_since FIRST_CONTAINER FIRST_VOLUME
# Removes what a scenario created (everything tracked from those positions on), so only the manager
# and the scenario that is running use the machine. Called after each scenario, not just at the end.
release_since() {
    local first_c="$1" first_v="$2" i
    local count_c=$((${#E2E_CONTAINERS[@]} - first_c)) count_v=$((${#E2E_VOLUMES[@]} - first_v))
    for ((i = first_c; i < ${#E2E_CONTAINERS[@]}; i++)); do
        docker rm -f "${E2E_CONTAINERS[i]}" > /dev/null 2>&1 || true
    done
    for ((i = first_v; i < ${#E2E_VOLUMES[@]}; i++)); do
        docker volume rm -f "${E2E_VOLUMES[i]}" > /dev/null 2>&1 || true
    done
    info "removed the scenario's ${count_c} containers and ${count_v} volumes"
    return 0
}

# wait_for SECONDS DESCRIPTION COMMAND...   (polls every 2s)
wait_for() {
    local timeout="$1" desc="$2"
    shift 2
    local waited=0
    until "$@" > /dev/null 2>&1; do
        if [[ "${waited}" -ge "${timeout}" ]]; then
            info "timed out after ${timeout}s waiting for: ${desc}"
            return 1
        fi
        sleep 2
        waited=$((waited + 2))
    done
    return 0
}

# assert DESCRIPTION COMMAND...
assert() {
    local desc="$1"
    shift
    if "$@" > /dev/null 2>&1; then pass "${desc}"; else fail "${desc}"; fi
    return 0
}

# ---- Wazuh manager ---------------------------------------------------------
#
# A Wazuh 5 manager keeps no alerts, archives or inventory of its own: it hands what the agents send to a
# Wazuh indexer, which these tests do not run. What the manager can say, through its API, is which agents are
# enrolled, whether each is active and which version and system it reports. What the agent says is on the
# agent's side: how many events it has produced (the state file), and the databases of its modules.

# Where the test manager keeps the credentials of its API. They are made up for each run.
MANAGER_API_USER="wazuh-internal-client"
MANAGER_API_PASSWORD=""

manager_ports_listening() {
    # 1517 (remoted over HTTPS) and 1515 (authd) listening: 0x05ED / 0x05EB in /proc/net/tcp.
    docker exec "${MANAGER}" bash -c "grep -qi ':05ED ' /proc/net/tcp && grep -qi ':05EB ' /proc/net/tcp"
    return
}

# manager_api PATH [curl options...] -> the manager API's answer for PATH (JSON)
manager_api() {
    local path="$1"
    shift
    docker exec -e "API_USER=${MANAGER_API_USER}" -e "API_PASSWORD=${MANAGER_API_PASSWORD}" "${MANAGER}" bash -c '
        url="$1"
        shift
        token="$(curl -sk -u "${API_USER}:${API_PASSWORD}" -X POST "https://localhost:55000/security/user/authenticate?raw=true")"
        curl -sk -H "Authorization: Bearer ${token}" "$@" "${url}"' _ "https://localhost:55000${path}" "$@"
    return
}

manager_api_ready() {
    [[ "$(manager_api / | jq -r '.data.api_version // empty')" == "${MANAGER_VERSION}" ]]
    return
}

# manager_certificates: what a Wazuh 5 manager needs before it starts, made with the manager image's own openssl.
# It does not make any for itself, and stops without them. The agent is not given the CA: it has to cope with a
# manager whose certificate it does not know, as one that has just been installed.
manager_certificates() {
    local certs="$1" authority="$2"
    docker volume create "${certs}" > /dev/null
    docker volume create "${authority}" > /dev/null
    track_volume "${certs}"
    track_volume "${authority}"
    docker run --rm --entrypoint bash -e "MANAGER_NAME=${MANAGER}" -v "${certs}:/certs" -v "${authority}:/ca" "wazuh/wazuh-manager:${MANAGER_VERSION}" -c '
        set -e
        cd /ca
        openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=e2e root" -keyout root-ca.key -out root-ca.pem 2> /dev/null
        printf "%s\n" "basicConstraints=critical,CA:FALSE" "subjectAltName=DNS:${MANAGER_NAME},DNS:localhost,IP:127.0.0.1" \
            "extendedKeyUsage=serverAuth,clientAuth" "keyUsage=digitalSignature,keyEncipherment" > /tmp/leaf.cnf
        for name in remoted apid; do
            openssl req -newkey rsa:2048 -nodes -subj "/CN=${MANAGER_NAME}" -keyout "/certs/${name}-key.pem" -out "/tmp/${name}.csr" 2> /dev/null
            openssl x509 -req -in "/tmp/${name}.csr" -CA root-ca.pem -CAkey root-ca.key -CAcreateserial -days 2 \
                -extfile /tmp/leaf.cnf -out "/certs/${name}.pem" 2> /dev/null
        done
        cp root-ca.pem /certs/root-ca.pem
        cp root-ca.pem /certs/indexer-ca.pem
        # The manager refuses a CA folder that does not belong to root, and certificates its own group cannot read.
        chown -R root:wazuh-manager /certs
        chown root:wazuh-manager root-ca.pem
        chown root:root /ca root-ca.key root-ca.srl
        chmod 750 /certs
        chmod 640 /certs/* root-ca.pem
        chmod 700 /ca
        chmod 600 root-ca.key' > /dev/null
    return
}

manager_start() {
    docker network create "${E2E_NET}" > /dev/null 2>&1 || true
    local certs="e2e-manager-certs-${E2E_ID}" authority="e2e-manager-ca-${E2E_ID}" suffix
    manager_certificates "${certs}" "${authority}" || { fail "the manager's certificates were made"; return 1; }
    # Passwords the manager accepts: letters of both cases, a digit and one of its special characters.
    suffix="$(docker run --rm --entrypoint bash "wazuh/wazuh-manager:${MANAGER_VERSION}" -c 'openssl rand -hex 12')"
    MANAGER_API_PASSWORD="Aa1-${suffix}"
    docker run -d --name "${MANAGER}" --hostname "${MANAGER}" --network "${E2E_NET}" \
        -e "WAZUH_MANAGER_API_PASSWORD=Bb2-${suffix}" -e "WAZUH_MANAGER_WUI_PASSWORD=${MANAGER_API_PASSWORD}" \
        -e "INDEXER_PASSWORD=Cc3-${suffix}" \
        -v "${certs}:/etc/wazuh-manager/certs" -v "${authority}:/etc/wazuh-manager/ca" \
        "wazuh/wazuh-manager:${MANAGER_VERSION}" > /dev/null
    track_container "${MANAGER}"
    wait_for 240 "manager listening on 1517 and 1515" manager_ports_listening || return 1
    wait_for 120 "the manager's API answering" manager_api_ready || return 1
    # Enrollment is open by default in these tests, as the app's own default asks for nothing but an address; the
    # "password" scenario turns the password on.
    manager_set_use_password no
    return
}

# manager_set_use_password yes|no: the manager asks agents for the password in its authd.pass, or does not
manager_set_use_password() {
    local setting="$1"
    docker exec "${MANAGER}" bash -c "
        sed -i 's#<use_password>[a-z]*</use_password>#<use_password>${setting}</use_password>#' /etc/wazuh-manager/wazuh-manager.conf
        grep -c '<use_password>${setting}</use_password>' /etc/wazuh-manager/wazuh-manager.conf" | grep -qx 1 || return 1
    docker exec "${MANAGER}" /var/wazuh-manager/bin/wazuh-manager-control restart > /dev/null 2>&1
    wait_for 240 "the manager listening again" manager_ports_listening || return 1
    wait_for 120 "the manager's API answering again" manager_api_ready
    return
}

# manager_agent NAME -> the manager's record of that agent, as one line of JSON (nothing if it has none)
manager_agent() {
    local name="$1"
    manager_api "/agents?q=name=${name}&select=id,name,status,ip,version,os.name,group" | jq -c '.data.affected_items[0] // empty'
    return
}

# manager_agent_line NAME -> "ID NAME STATUS" for that agent, or nothing
manager_agent_line() {
    local name="$1"
    manager_agent "${name}" | jq -r '"\(.id) \(.name) \(.status)"'
    return
}

manager_agent_active() {
    local name="$1" line
    line="$(manager_agent_line "${name}")"
    [[ "${line}" == *" active" ]]
    return
}

manager_agent_id() {
    local name="$1"
    manager_agent_line "${name}" | cut -d' ' -f1
    return 0
}

manager_agent_count() {
    manager_api "/agents?limit=1" | jq -r '.data.total_affected_items'
    return
}

# manager_remove_agent ID: the manager forgets the agent (what its owner does in the dashboard)
manager_remove_agent() {
    local id="$1"
    manager_api "/agents?agents_list=${id}&status=all&older_than=0s" -X DELETE > /dev/null
    return
}

# manager_item NAME JQ-FILTER -> JQ-FILTER applied to the manager's record of the agent
manager_item() {
    local name="$1" filter="$2"
    manager_agent "${name}" | jq -r "${filter}"
    return
}

# ---- What the agent says --------------------------------------------------------

# agent_state CONTAINER KEY -> one value of the agent's state file
agent_state() {
    local c="$1" key="$2"
    docker exec "${c}" sed -n "s/^${key}='\(.*\)'\$/\1/p" /var/ossec/var/run/wazuh-agentd.state 2> /dev/null
    return 0
}

# agent_events CONTAINER -> how many events the agent has produced since it started
agent_events() {
    local c="$1" count
    count="$(agent_state "${c}" msg_count)"
    echo "${count:-0}"
    return 0
}

# agent_events_reach CONTAINER COUNT: the agent has produced at least that many events (a predicate for wait_for)
agent_events_reach() {
    local c="$1" want="$2"
    [[ "$(agent_events "${c}")" -ge "${want}" ]]
    return
}

# agent_db CONTAINER DATABASE SQL -> the rows of a query on one of the agent's databases (under /var/ossec/queue),
# one line per row, columns joined with "|". The file is copied out first and read there: the agent has it open, and
# what it wrote last may still be in the write-ahead log next to it, so that is copied as well.
agent_db() {
    local c="$1" database="$2" sql="$3" copy rc
    copy="$(mktemp)"
    if ! docker exec "${c}" cat "/data/ossec/queue/${database}" > "${copy}" 2> /dev/null; then
        rm -f "${copy}"
        return 1
    fi
    docker exec "${c}" cat "/data/ossec/queue/${database}-wal" > "${copy}-wal" 2> /dev/null || rm -f "${copy}-wal"
    python3 -I -c '
import sqlite3
import sys

connection = sqlite3.connect(sys.argv[1])
for row in connection.execute(sys.argv[2]):
    print("|".join("" if value is None else str(value) for value in row))
' "${copy}" "${sql}"
    rc=$?
    rm -f "${copy}" "${copy}-wal" "${copy}-shm"
    return "${rc}"
}

# fim_diagnostics CONTAINER: what the agent's file integrity database holds, for a test that did not find its file
fim_diagnostics() {
    local c="$1"
    info "the agent's file integrity database:"
    docker exec "${c}" ls -la /data/ossec/queue/fim/db 2>&1 | sed 's/^/        /' || true
    agent_db "${c}" fim/db/fim.db "SELECT name FROM sqlite_master WHERE type = 'table'" 2>&1 | sed 's/^/        table: /' || true
    agent_db "${c}" fim/db/fim.db "SELECT path, substr(hash_sha256, 1, 12) FROM file_entry LIMIT 15" 2>&1 | sed 's/^/        entry: /' || true
}

# agent_db_has CONTAINER DATABASE SQL: the query returns a row (a predicate for wait_for)
agent_db_has() {
    local rows
    rows="$(agent_db "$@")" || return 1
    [[ -n "${rows}" ]]
    return
}

container_healthy() {
    local name="$1"
    [[ "$(docker inspect -f '{{.State.Health.Status}}' "${name}" 2> /dev/null)" == healthy ]]
    return
}

# The log is captured before it is searched. Piping `docker logs` into `grep -q` under
# pipefail turns a successful match into a failure: grep exits at the first match, docker
# gets SIGPIPE, and the pipeline reports 141. That would also make "must NOT contain" checks
# pass for the wrong reason.
container_log_has() {
    local name="$1" text="$2" logs
    logs="$(docker logs "${name}" 2>&1)"
    grep -qF -- "${text}" <<< "${logs}"
    return
}

# container_log_matches CONTAINER EXTENDED-REGEX (case-insensitive)
container_log_matches() {
    local name="$1" pattern="$2" logs
    logs="$(docker logs "${name}" 2>&1)"
    grep -qiE -- "${pattern}" <<< "${logs}"
    return
}

# ---- The app under test ----------------------------------------------------

# write_options VOLUME JSON   puts /data/options.json into the app's data volume
#
# The app monitors the Home Assistant OS host unless told otherwise, which needs the host's process
# namespace (see host_agent_start). Most scenarios test the agent itself in a plain container, so
# "monitor_host" is false unless the options say otherwise.
write_options() {
    local volume="$1" json="$2"
    docker volume create "${volume}" > /dev/null
    track_volume "${volume}"
    printf '%s' "${json}" | jq -c '{monitor_host: false} + .' | docker run --rm -i -v "${volume}:/data" --entrypoint bash "${IMAGE}" \
        -c 'cat > /data/options.json'
    return
}

# agent_start NAME VOLUME [extra docker run args...]
agent_start() {
    local name="$1" volume="$2"
    shift 2
    docker rm -f "${name}" > /dev/null 2>&1 || true
    # --init: Home Assistant starts an app under Docker's init unless the app opts out.
    docker run -d --init --name "${name}" --network "${E2E_NET}" -v "${volume}:/data" "$@" "${IMAGE}" > /dev/null
    track_container "${name}"
    return 0
}

# container_log_count CONTAINER TEXT -> how many log lines contain TEXT
container_log_count() {
    local name="$1" text="$2" logs
    logs="$(docker logs "${name}" 2>&1)"
    grep -cF -- "${text}" <<< "${logs}" || true
    return 0
}

# container_log_has_at_least CONTAINER TEXT COUNT (a predicate for wait_for)
container_log_has_at_least() {
    local name="$1" text="$2" count="$3"
    [[ "$(container_log_count "${name}" "${text}")" -ge "${count}" ]]
    return
}

# agent_settle CONTAINER
# The first time an agent connects, the manager sends it the group configuration and Wazuh asks for a
# restart. The app does that restart itself (it looks for the request every few seconds), and events
# produced while it happens are not delivered, so tests that inject events, or that stop the agent
# themselves, wait until it is over.
agent_settle() {
    local c="$1"
    if wait_for 90 "first-connection configuration reload" container_log_has "${c}" \
        "Agent is reloading due to shared configuration changes"; then
        wait_for 120 "the app has restarted the agent" container_log_has_at_least "${c}" "Wazuh agent running:" 2 \
            || info "no restart of the agent seen"
    else
        info "no configuration reload seen"
    fi
    wait_for 120 "agent connected again after the reload" docker exec "${c}" wazuh-ha-healthcheck
    sleep 5
    return 0
}

agent_log() {
    local name="$1"
    docker logs "${name}" 2>&1
    return
}

# dump_agent NAME  (diagnostics on failure)
dump_agent() {
    local name="$1"
    info "---- last 40 lines of ${name} ----"
    docker logs --tail 40 "${name}" 2>&1 | sed 's/^/    | /'
    return 0
}

# ---- The status page ---------------------------------------------------------

# ui_get HOST PATH [curl options...] -> the response body. The request comes from a helper
# container on the test network, like a client other than the Supervisor would.
ui_get() {
    local host="$1" path="$2"
    shift 2
    docker run --rm --network "${E2E_NET}" --entrypoint curl "${IMAGE}" -sS -m 10 "$@" "http://${host}:8099${path}"
    return
}

# ui_code HOST PATH [curl options...] -> the HTTP status code
ui_code() {
    local host="$1" path="$2"
    shift 2
    docker run --rm --network "${E2E_NET}" --entrypoint curl "${IMAGE}" -sS -m 10 -o /dev/null -w '%{http_code}' "$@" "http://${host}:8099${path}"
    return
}

# ui_json HOST PATH JQ-FILTER
ui_json() {
    local host="$1" path="$2" filter="$3"
    ui_get "${host}" "${path}" | jq -r "${filter}"
    return
}

# ui_state_is HOST STATE... : the page reports one of the given states (a predicate for wait_for)
ui_state_is() {
    local host="$1" state current
    shift
    current="$(ui_json "${host}" /api/status .state 2> /dev/null)"
    for state in "$@"; do
        [[ "${current}" == "${state}" ]] && return 0
    done
    return 1
}

summary() {
    printf '\n\033[1m%s passed, %s failed\033[0m\n' "${PASSED}" "${FAILED}"
    [[ "${FAILED}" -eq 0 ]]
    return
}
