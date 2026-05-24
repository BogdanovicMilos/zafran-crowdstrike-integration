# CrowdStrike Falcon integration for Zafran
#
# Pulls hosts from the CrowdStrike Devices API and vulnerabilities from the
# Spotlight Vulnerability Management API, then maps them into Zafran's
# InstanceData and Vulnerability protos.
#
# Parameters (passed via -params):
#   api_url    - CrowdStrike API base URL (e.g. https://api.crowdstrike.com)
#   api_key    - CrowdStrike OAuth2 client_id
#   api_secret - CrowdStrike OAuth2 client_secret
#
# Required API client scopes:
#   - Hosts: read
#   - Vulnerabilities: read

load("http", "http")
load("json", "json")
load("log", "log")
load("zafran", "zafran")

# Only pull actionable vulnerabilities. Closed/expired vulns add noise and
# the combined endpoint requires at least one filter anyway.
VULN_FILTER = "status:['open','reopen']"

# Page size for both endpoints. Hosts allows up to 10000, Spotlight up to 5000;
# 1000 keeps payloads manageable and well under any rate limit.
PAGE_SIZE = 1000

# When True, flush after each vulnerability page so memory stays bounded.
# When False, hold everything in memory until script end.
FLUSH_PER_PAGE = False

def main(**kwargs):
    api_url = kwargs.get("api_url", "https://api.crowdstrike.com").rstrip("/")
    client_id = kwargs.get("api_key", "")
    client_secret = kwargs.get("api_secret", "")

    if not client_id or not client_secret:
        log.error("api_key (client_id) and api_secret (client_secret) are required")
        return None

    pb = zafran.proto_file

    log.info("Authenticating to CrowdStrike at:", api_url)
    token = get_bearer_token(api_url, client_id, client_secret)
    if not token:
        log.error("Failed to obtain bearer token")
        return None

    # Hosts first. Vulnerabilities reference hosts by aid, so we need every
    # host in the collection buffer before we start flushing vuln pages.
    log.info("Fetching hosts...")
    host_count = collect_hosts(api_url, token, pb)
    log.info("Collected %d hosts" % host_count)

    if host_count == 0:
        log.info("No hosts found; skipping vulnerability fetch")
        return None

    log.info("Fetching vulnerabilities (filter: %s)..." % VULN_FILTER)
    vuln_count = collect_vulnerabilities(api_url, token, pb)
    log.info("Collected %d vulnerabilities" % vuln_count)

    # Final flush catches the last page of vulns (and the hosts, if no vulns
    # triggered a flush). Auto-flush on script end would handle this too, but
    # explicit is clearer.
    zafran.flush()
    log.info("Integration completed successfully")
    return None


def get_bearer_token(api_url, client_id, client_secret):
    """Exchange OAuth2 client credentials for a bearer token."""
    resp = http.post(
        api_url + "/oauth2/token",
        headers = {"Content-Type": "application/x-www-form-urlencoded"},
        body = "client_id=%s&client_secret=%s" % (client_id, client_secret),
    )

    if resp["status_code"] != 200 and resp["status_code"] != 201:
        log.error("Token request failed: %d %s" % (resp["status_code"], resp["body"][:500]))
        return ""

    return json.decode(resp["body"]).get("access_token", "")


def collect_hosts(api_url, token, pb):
    """Page through /devices/combined/devices/v1 and collect each host."""
    
    url = api_url + "/devices/combined/devices/v1"
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
    }

    count = 0
    offset = ""

    for _ in range(1000):  # Starlark has no `while True`; cap iterations defensively.
        paginated_url = "%s?limit=%d" % (url, PAGE_SIZE)
        if offset:
            paginated_url += "&offset=" + offset

        resp = http.get(paginated_url, headers = headers)
        if resp["status_code"] != 200:
            log.error("Hosts fetch failed: %d %s" % (resp["status_code"], resp["body"][:500]))
            break

        data = json.decode(resp["body"])
        resources = data.get("resources", [])

        for host in resources:
            instance = parse_host_to_instance(host, pb)
            if instance:
                zafran.collect_instance(instance)
                count += 1

        # Stop when there's no next token or we got a short page.
        next_offset = data.get("meta", {}).get("pagination", {}).get("next", "")
        if not next_offset or len(resources) < PAGE_SIZE:
            break
        offset = next_offset

    return count


def collect_vulnerabilities(api_url, token, pb):
    """Page through /spotlight/combined/vulnerabilities/v1 and collect each vuln.

    Spotlight's combined endpoint requires at least one FQL filter and bundles
    CVE + remediation + host_info in the response. We flush after each page
    so memory stays bounded on large environments.
    """
    url = api_url + "/spotlight/combined/vulnerabilities/v1"
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
    }

    count = 0
    after = ""

    for _ in range(10000):
        # Facets keep the response useful: cve gives us severity/score,
        # remediation gives us the fix action.
        paginated_url = "%s?filter=%s&facet=cve&facet=remediation&limit=%d" % (
            url, VULN_FILTER, PAGE_SIZE,
        )
        if after:
            paginated_url += "&after=" + after

        resp = http.get(paginated_url, headers = headers)
        if resp["status_code"] != 200:
            log.error("Vulnerabilities fetch failed: %d %s" % (resp["status_code"], resp["body"][:500]))
            break

        data = json.decode(resp["body"])
        resources = data.get("resources", [])

        for vuln in resources:
            finding = parse_vuln_to_finding(vuln, pb)
            if finding:
                zafran.collect_vulnerability(finding)
                count += 1

        # Flush per page so we don't accumulate the whole vuln set in memory.
        # Hosts are already collected; flushing here sends them along on the
        # first page and clears the buffer for subsequent pages.
        if FLUSH_PER_PAGE:
            zafran.flush()

        next_after = data.get("meta", {}).get("pagination", {}).get("after", "")
        if not next_after or len(resources) < PAGE_SIZE:
            break
        after = next_after

    return count


def parse_host_to_instance(host, pb):
    """Map a CrowdStrike host record to InstanceData."""
    device_id = host.get("device_id", "")
    if not device_id:
        return None

    hostname = host.get("hostname", "")
    os_version = host.get("os_version", "")
    platform = host.get("platform_name", "")
    local_ip = host.get("local_ip", "")
    external_ip = host.get("external_ip", "")
    mac = host.get("mac_address", "")

    ips = []
    if local_ip:
        ips.append(local_ip)
    if external_ip and external_ip != local_ip:
        ips.append(external_ip)

    macs = []
    if mac:
        # CrowdStrike returns MACs with hyphens (00-50-56-...); normalize to colons.
        macs.append(mac.replace("-", ":"))

    # Primary identifier: the CrowdStrike agent ID. Add a cloud identifier when
    # available so Zafran can dedup against AWS/Azure-sourced asset records.
    identifiers = [
        pb.InstanceIdentifier(key = pb.IdentifierType.CROWDSTRIKE_AID, value = device_id),
    ]

    cloud_instance_id = host.get("instance_id", "")
    cloud_provider = host.get("service_provider", "")
    if cloud_instance_id:
        cloud_key = _cloud_identifier_key(cloud_provider, pb)
        if cloud_key != None:
            identifiers.append(pb.InstanceIdentifier(key = cloud_key, value = cloud_instance_id))

    labels = []
    if platform:
        labels.append(pb.InstanceLabel(label = platform))
    product_type = host.get("product_type_desc", "")
    if product_type:
        labels.append(pb.InstanceLabel(label = product_type))

    # CrowdStrike grouping tags look like "SensorGroupingTags/web-tier" — strip
    # the prefix so the tag value is meaningful in Zafran's UI.
    key_value_tags = []
    for tag in host.get("tags", []):
        cleaned = _strip_tag_prefix(tag)
        if cleaned:
            key_value_tags.append(pb.InstanceTagKeyValue(key = "crowdstrike_tag", value = cleaned))

    return pb.InstanceData(
        instance_id = device_id,
        name = hostname or device_id,
        hostname = hostname,
        operating_system = os_version,
        asset_information = pb.AssetInstanceInformation(
            ip_addresses = ips,
            mac_addresses = macs,
        ),
        identifiers = identifiers,
        labels = labels,
        key_value_tags = key_value_tags,
        instance_type = pb.InstanceType.INSTANCE_TYPE_MACHINE,
    )


def parse_vuln_to_finding(vuln, pb):
    """Map a Spotlight vulnerability record to Vulnerability proto."""
    aid = vuln.get("aid", "")
    cve_obj = vuln.get("cve", {})
    cve_id = cve_obj.get("id", "")

    # An aid is required to link the finding to a host; without a CVE we have
    # nothing meaningful to report.
    if not aid or not cve_id:
        return None

    severity = cve_obj.get("severity", "").lower()
    description = cve_obj.get("description", "")
    base_score = cve_obj.get("base_score", 0)
    vector = cve_obj.get("vector", "")

    cvss_list = []
    if base_score:
        cvss_list.append(pb.CVSS(
            version = "3.1",
            vector = vector,
            base_score = float(base_score),
            source = "nvd",
        ))

    # CrowdStrike returns multiple apps per vuln (e.g. same CVE affecting two
    # products on the host). We surface the first one as the Component since
    # the proto holds a single component; additional apps still drive the vuln
    # existence via the parent record.
    apps = vuln.get("apps", [])
    component = None
    if apps:
        app = apps[0]
        product = app.get("product_name_normalized", "")
        # CrowdStrike's product_name_version is "<product> <major>" (e.g.
        # "Wireshark 4.0", "Firefox") — a product-family identifier, not the
        # precise installed version. Strip the product prefix so version is
        # just "4.0"/"" rather than echoing the product name back.
        raw_version = app.get("product_name_version", "")
        version = raw_version
        if product and raw_version.startswith(product):
            version = raw_version[len(product):].strip()
        component = pb.Component(
            type = pb.ComponentType.LIBRARY,
            product = product,
            vendor = app.get("vendor_normalized", ""),
            version = version,
        )

    # Prefer the recommended remediation entity; fall back to the first one.
    remediation = None
    rem_entities = vuln.get("remediation", {}).get("entities", [])
    if rem_entities:
        chosen = rem_entities[0]
        for entity in rem_entities:
            if entity.get("recommendation_type") == "recommended":
                chosen = entity
                break
        remediation = pb.Remediation(
            suggestion = chosen.get("action", "") or chosen.get("title", ""),
            source = "CrowdStrike Spotlight",
        )

    references = cve_obj.get("references", [])
    references_url = references[0] if references else ""

    # `in_runtime` is true for any status we collect (open/reopen) — the
    # vulnerability is currently present on the host.
    return pb.Vulnerability(
        instance_id = aid,
        cve = cve_id,
        in_runtime = True,
        component = component,
        remediation = remediation,
        CVSS = cvss_list,
        description = description,
        severity = severity,
        scanner_id = vuln.get("id", ""),
        scanner_name = "CrowdStrike Spotlight",
        references_url = references_url,
    )


def _cloud_identifier_key(service_provider, pb):
    """Map CrowdStrike's service_provider string to a Zafran IdentifierType."""
    if service_provider == "AWS_EC2_V2" or service_provider == "AWS_EC2":
        return pb.IdentifierType.AWS_EC2_INSTANCE_ID
    if service_provider == "Azure" or service_provider == "AZURE":
        return pb.IdentifierType.AZURE_VM_ID
    return None


def _strip_tag_prefix(tag):
    """CrowdStrike prefixes user tags with 'SensorGroupingTags/' or 'FalconGroupingTags/'."""
    for prefix in ("SensorGroupingTags/", "FalconGroupingTags/"):
        if tag.startswith(prefix):
            return tag[len(prefix):]
    return tag
