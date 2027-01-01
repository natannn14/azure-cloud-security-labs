"""Unit tests for scripts/audit_azure.py."""

import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "audit_azure.py"
spec = importlib.util.spec_from_file_location("audit_azure", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

EVIDENCE = pathlib.Path(__file__).resolve().parents[1] / "evidence"


class TestAuditAzure(unittest.TestCase):
    def test_sample_files_flag_expected_findings(self):
        findings = audit.audit_files(
            [
                str(EVIDENCE / "sample-role-assignments.json"),
                str(EVIDENCE / "sample-nsgs.json"),
                str(EVIDENCE / "sample-storage.json"),
            ]
        )
        types = {f["type"] for f in findings}
        self.assertIn("broad_rbac_subscription_scope", types)
        self.assertIn("nsg_admin_port_open_to_internet", types)
        self.assertIn("storage_anonymous_blob_access", types)
        self.assertIn("storage_weak_tls", types)
        # HTTPS from * is not an admin port, must not flag as NSG finding.
        self.assertEqual(
            sum(1 for f in findings if f["type"] == "nsg_admin_port_open_to_internet"),
            1,
        )

    def test_hardened_storage_passes(self):
        findings = audit.audit_storage(
            [
                {
                    "name": "stok",
                    "allowBlobPublicAccess": False,
                    "minimumTlsVersion": "TLS1_2",
                    "allowSharedKeyAccess": False,
                    "publicNetworkAccess": "Disabled",
                }
            ]
        )
        self.assertEqual(findings, [])

    def test_reader_at_rg_scope_passes(self):
        findings = audit.audit_role_assignments(
            [
                {
                    "principalName": "lab-readers",
                    "roleDefinitionName": "Reader",
                    "scope": "/subscriptions/x/resourceGroups/rg-lab",
                }
            ]
        )
        self.assertEqual(findings, [])


SUB = "/subscriptions/00000000-0000-0000-0000-000000000000"


def nsg(*rules):
    return [{"name": "nsg-test", "securityRules": list(rules)}]


def rule(**overrides):
    base = {
        "name": "r",
        "access": "Allow",
        "direction": "Inbound",
        "priority": 100,
        "protocol": "Tcp",
        "sourceAddressPrefix": "*",
        "destinationPortRange": "22",
        "destinationAddressPrefix": "*",
        "sourcePortRange": "*",
    }
    base.update(overrides)
    return base


def hardened_storage(**overrides):
    base = {
        "name": "stok",
        "allowBlobPublicAccess": False,
        "minimumTlsVersion": "TLS1_2",
        "allowSharedKeyAccess": False,
        "publicNetworkAccess": "Disabled",
    }
    base.update(overrides)
    return base


def types(findings):
    return [f["type"] for f in findings]


class TestNsgBlindSpots(unittest.TestCase):
    """Each test is a way a real misconfiguration used to slip through."""

    def test_port_range_containing_22_is_flagged(self):
        self.assertEqual(len(audit.audit_nsgs(nsg(rule(destinationPortRange="20-30")))), 1)

    def test_all_ports_open_is_flagged_for_both_admin_ports(self):
        findings = audit.audit_nsgs(
            nsg(rule(destinationPortRange="0-65535", sourceAddressPrefix="Internet"))
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("22,3389", findings[0]["detail"])

    def test_port_list_is_parsed(self):
        findings = audit.audit_nsgs(nsg(rule(destinationPortRange=None, destinationPortRanges=["80", "3389"])))
        self.assertEqual(len(findings), 1)

    def test_internet_as_second_source_prefix_is_flagged(self):
        findings = audit.audit_nsgs(
            nsg(rule(sourceAddressPrefix=None, sourceAddressPrefixes=["10.0.0.0/24", "0.0.0.0/0"]))
        )
        self.assertEqual(len(findings), 1)

    def test_ipv6_any_is_flagged(self):
        self.assertEqual(len(audit.audit_nsgs(nsg(rule(sourceAddressPrefix="::/0")))), 1)

    def test_https_and_private_sources_are_not_flagged(self):
        self.assertEqual(audit.audit_nsgs(nsg(rule(destinationPortRange="443"))), [])
        self.assertEqual(audit.audit_nsgs(nsg(rule(sourceAddressPrefix="203.0.113.10/32"))), [])
        self.assertEqual(audit.audit_nsgs(nsg(rule(destinationPortRange="23-80"))), [])

    def test_earlier_deny_for_the_same_port_cancels_the_allow(self):
        deny = rule(access="Deny", priority=90, name="deny-ssh")
        self.assertEqual(audit.audit_nsgs(nsg(deny, rule(priority=100))), [])

    def test_deny_with_a_later_priority_does_not_cancel_the_allow(self):
        deny = rule(access="Deny", priority=200, name="deny-ssh")
        self.assertEqual(len(audit.audit_nsgs(nsg(deny, rule(priority=100)))), 1)

    def test_deny_for_a_different_port_does_not_cancel_the_allow(self):
        deny = rule(access="Deny", priority=90, destinationPortRange="3389")
        self.assertEqual(len(audit.audit_nsgs(nsg(deny, rule(priority=100)))), 1)

    def test_deny_for_a_private_source_does_not_cancel_the_internet_allow(self):
        deny = rule(access="Deny", priority=90, sourceAddressPrefix="10.0.0.0/8")
        self.assertEqual(len(audit.audit_nsgs(nsg(deny, rule(priority=100)))), 1)

    def test_outbound_rules_are_ignored(self):
        self.assertEqual(audit.audit_nsgs(nsg(rule(direction="Outbound"))), [])

    def test_internet_cidrs_are_unioned_within_one_rule(self):
        findings = audit.audit_nsgs(
            nsg(
                rule(
                    sourceAddressPrefix=None,
                    sourceAddressPrefixes=["0.0.0.0/1", "128.0.0.0/1"],
                )
            )
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("sources in rules r together cover the IPv4 internet", findings[0]["detail"])

    def test_internet_cidrs_are_unioned_across_allow_rules_in_one_nsg(self):
        findings = audit.audit_nsgs(
            nsg(
                rule(name="ssh-lower-half", sourceAddressPrefix="0.0.0.0/1"),
                rule(name="ssh-upper-half", sourceAddressPrefix="128.0.0.0/1"),
            )
        )
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertIn("ssh-lower-half, ssh-upper-half", finding["detail"])
            self.assertIn("cover the IPv4 internet", finding["detail"])

    def test_single_half_of_internet_is_not_reported(self):
        self.assertEqual(audit.audit_nsgs(nsg(rule(sourceAddressPrefix="0.0.0.0/1"))), [])

    def test_leaving_out_non_public_ranges_does_not_hide_an_open_rule(self):
        private = [n for n in map(audit.ipaddress.ip_network, ("10.0.0.0/8", "224.0.0.0/3"))]
        everything = [audit.ipaddress.ip_network("0.0.0.0/0")]
        for net in private:
            everything = [
                part for whole in everything
                for part in (whole.address_exclude(net) if net.subnet_of(whole) else [whole])
            ]
        public_only = [str(net) for net in everything]
        for sources in (public_only, ["2000::/3"]):
            with self.subTest(sources=sources):
                opened = rule(sourceAddressPrefix=None, sourceAddressPrefixes=sources)
                self.assertEqual(len(audit.audit_nsgs(nsg(opened))), 1)
        for sources in (public_only[:-1], ["10.0.0.0/8", "192.168.0.0/16"], ["2001:db8::/32"]):
            with self.subTest(sources=sources):
                limited = rule(sourceAddressPrefix=None, sourceAddressPrefixes=sources)
                self.assertEqual(audit.audit_nsgs(nsg(limited)), [])

    def test_four_quarter_ranges_cover_the_ipv4_internet(self):
        findings = audit.audit_nsgs(
            nsg(
                rule(
                    sourceAddressPrefix=None,
                    sourceAddressPrefixes=[
                        "0.0.0.0/2",
                        "64.0.0.0/2",
                        "128.0.0.0/2",
                        "192.0.0.0/2",
                    ],
                )
            )
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("cover the IPv4 internet", findings[0]["detail"])

    def test_ipv6_halves_cover_the_internet(self):
        for port in ("22", "3389"):
            for separate_rules in (False, True):
                with self.subTest(port=port, separate_rules=separate_rules):
                    if separate_rules:
                        rules = (
                            rule(name="ipv6-lower", destinationPortRange=port, sourceAddressPrefix="::/1"),
                            rule(name="ipv6-upper", destinationPortRange=port, sourceAddressPrefix="8000::/1"),
                        )
                    else:
                        rules = (
                            rule(
                                destinationPortRange=port,
                                sourceAddressPrefix=None,
                                sourceAddressPrefixes=["::/1", "8000::/1"],
                            ),
                        )
                    findings = audit.audit_nsgs(nsg(*rules))
                    self.assertEqual(len(findings), 2 if separate_rules else 1)
                    for finding in findings:
                        self.assertIn("cover the IPv6 internet", finding["detail"])

    def test_cidrs_for_different_ports_or_protocols_are_not_unioned(self):
        self.assertEqual(
            audit.audit_nsgs(
                nsg(
                    rule(destinationPortRange="22", sourceAddressPrefix="0.0.0.0/1"),
                    rule(destinationPortRange="3389", sourceAddressPrefix="128.0.0.0/1"),
                )
            ),
            [],
        )
        self.assertEqual(
            audit.audit_nsgs(
                nsg(
                    rule(
                        protocol="Tcp",
                        destinationPortRange="3389",
                        sourceAddressPrefix="0.0.0.0/1",
                    ),
                    rule(
                        protocol="Udp",
                        destinationPortRange="3389",
                        sourceAddressPrefix="128.0.0.0/1",
                    ),
                )
            ),
            [],
        )

    def test_cidrs_in_different_nsgs_are_not_unioned(self):
        self.assertEqual(
            audit.audit_nsgs(
                [
                    *nsg(rule(name="first", sourceAddressPrefix="0.0.0.0/1")),
                    *nsg(rule(name="second", sourceAddressPrefix="128.0.0.0/1")),
                ]
            ),
            [],
        )

    def test_earlier_deny_of_one_half_or_the_whole_blocks_the_union(self):
        allow = rule(
            name="ssh-halves",
            priority=100,
            sourceAddressPrefix=None,
            sourceAddressPrefixes=["0.0.0.0/1", "128.0.0.0/1"],
        )
        for denied_source in ("0.0.0.0/1", "*"):
            with self.subTest(denied_source=denied_source):
                deny = rule(
                    name="deny-before-allow",
                    access="Deny",
                    priority=90,
                    sourceAddressPrefix=denied_source,
                )
                self.assertEqual(audit.audit_nsgs(nsg(deny, allow)), [])

    def test_udp_ssh_and_outbound_split_sources_are_not_reported(self):
        lower = rule(protocol="Udp", sourceAddressPrefix="0.0.0.0/1")
        upper = rule(protocol="Udp", sourceAddressPrefix="128.0.0.0/1")
        self.assertEqual(audit.audit_nsgs(nsg(lower, upper)), [])
        self.assertEqual(
            audit.audit_nsgs(nsg(rule(direction="Outbound", sourceAddressPrefix="*"))),
            [],
        )

    def test_split_sources_are_reported_for_rdp_tcp_and_udp(self):
        for protocol in ("Tcp", "Udp"):
            with self.subTest(protocol=protocol):
                findings = audit.audit_nsgs(
                    nsg(
                        rule(
                            protocol=protocol,
                            destinationPortRange="3389",
                            sourceAddressPrefix=None,
                            sourceAddressPrefixes=["0.0.0.0/1", "128.0.0.0/1"],
                        )
                    )
                )
                self.assertEqual(len(findings), 1)
                self.assertIn("allows 3389", findings[0]["detail"])


class TestNsgPartialDeny(unittest.TestCase):
    """A Deny hides an Allow only if it blocks everything the Allow lets in."""

    def audit_pair(self, allow=None, *denies, **deny):
        """Findings for an Allow at 200 behind Denies at 100, 101, ..."""
        denies = denies or ({},)
        if deny:
            denies = (deny,)
        rules = [
            rule(**{"access": "Deny", "name": f"d{i}", "priority": 100 + i, **d})
            for i, d in enumerate(denies)
        ]
        return audit.audit_nsgs(nsg(*rules, rule(**{"priority": 200, **(allow or {})})))

    def assertExposed(self, findings, ports="22"):
        self.assertEqual(len(findings), 1)
        self.assertIn(f"allows {ports} from", findings[0]["detail"])

    def test_udp_deny_does_not_hide_tcp_ssh(self):
        self.assertExposed(self.audit_pair(protocol="Udp"))

    def test_udp_deny_does_not_hide_ssh_allowed_on_any_protocol(self):
        self.assertExposed(self.audit_pair({"protocol": "*"}, protocol="Udp"))

    def test_tcp_deny_closes_ssh_allowed_on_any_protocol(self):
        self.assertEqual(self.audit_pair({"protocol": "*"}, protocol="TCP"), [])

    def test_one_protocol_is_not_enough_for_rdp(self):
        rdp = {"protocol": "*", "destinationPortRange": "3389"}
        for protocol in ("Tcp", "Udp"):
            deny = {"protocol": protocol, "destinationPortRange": "3389"}
            self.assertExposed(self.audit_pair(rdp, deny), "3389")

    def test_tcp_and_udp_denies_together_close_rdp(self):
        rdp = {"protocol": "*", "destinationPortRange": "3389"}
        denies = [{"protocol": p, "destinationPortRange": "3389"} for p in ("Tcp", "Udp")]
        self.assertEqual(self.audit_pair(rdp, *denies), [])

    def test_tcp_deny_closes_ssh_but_leaves_rdp_over_udp(self):
        both = {"protocol": "*", "destinationPortRange": "*"}
        self.assertExposed(self.audit_pair(both, destinationPortRange="*"), "3389")

    def test_deny_for_one_destination_does_not_hide_the_allow(self):
        self.assertExposed(self.audit_pair(destinationAddressPrefix="10.0.0.4"))

    def test_plural_destinations_must_all_be_covered(self):
        allow = {"destinationAddressPrefix": "", "destinationAddressPrefixes": ["10.0.0.4", "10.0.1.4"]}
        self.assertExposed(self.audit_pair(allow, destinationAddressPrefix="10.0.0.0/24"))
        self.assertEqual(self.audit_pair(allow, destinationAddressPrefix="10.0.0.0/16"), [])
        deny = {"destinationAddressPrefix": "", "destinationAddressPrefixes": ["10.0.0.4", "10.0.1.4"]}
        self.assertEqual(self.audit_pair(allow, deny), [])

    def test_application_security_groups_are_matched_by_id(self):
        def to(*names):
            return {
                "destinationAddressPrefix": "",
                "destinationApplicationSecurityGroups": [{"id": n} for n in names],
            }

        self.assertExposed(self.audit_pair(None, to("web")))
        self.assertExposed(self.audit_pair(to("web"), to("db")))
        self.assertExposed(self.audit_pair(to("web", "db"), to("web")))
        self.assertEqual(self.audit_pair(to("web"), to("WEB")), [])
        self.assertEqual(self.audit_pair(to("web"), destinationAddressPrefix="*"), [])

    def test_application_security_groups_without_an_id_never_match(self):
        unknown = {"destinationAddressPrefix": "", "destinationApplicationSecurityGroups": [{}]}
        self.assertExposed(self.audit_pair(unknown, unknown))

    def test_ipv4_deny_does_not_hide_an_ipv6_allow(self):
        self.assertExposed(self.audit_pair({"sourceAddressPrefix": "::/0"}, sourceAddressPrefix="0.0.0.0/0"))

    def test_ipv4_deny_does_not_hide_an_allow_from_any_or_internet(self):
        for source in ("*", "Internet"):
            allow = {"sourceAddressPrefix": source}
            self.assertExposed(self.audit_pair(allow, sourceAddressPrefix="0.0.0.0/0"))

    def test_ipv6_deny_does_not_hide_an_ipv4_allow(self):
        self.assertExposed(self.audit_pair({"sourceAddressPrefix": "0.0.0.0/0"}, sourceAddressPrefix="::/0"))

    def test_deny_from_any_or_internet_covers_both_ip_versions(self):
        for deny in ("*", "Internet"):
            for allow in ("*", "Internet", "0.0.0.0/0", "::/0"):
                findings = self.audit_pair({"sourceAddressPrefix": allow}, sourceAddressPrefix=deny)
                self.assertEqual(findings, [], f"deny {deny}, allow {allow}")

    def test_ipv4_and_ipv6_denies_add_up(self):
        v4, v6 = {"sourceAddressPrefix": "0.0.0.0/0"}, {"sourceAddressPrefix": "::/0"}
        self.assertEqual(self.audit_pair(None, v4, v6), [])
        plural = {"sourceAddressPrefix": "", "sourceAddressPrefixes": ["0.0.0.0/0", "::/0"]}
        self.assertEqual(self.audit_pair(None, plural), [])

    def test_deny_for_one_source_port_does_not_hide_the_allow(self):
        self.assertExposed(self.audit_pair(sourcePortRange="1000"))
        self.assertExposed(self.audit_pair(sourcePortRange="", sourcePortRanges=["1000", "2000-3000"]))

    def test_deny_covering_the_allowed_source_ports_cancels_it(self):
        self.assertEqual(self.audit_pair({"sourcePortRange": "1000"}, sourcePortRange="1-2000"), [])
        self.assertEqual(self.audit_pair(sourcePortRange="0-65535"), [])
        self.assertEqual(self.audit_pair(sourcePortRange="", sourcePortRanges=["*"]), [])

    def test_fields_missing_from_a_deny_are_not_full_coverage(self):
        for field in ("protocol", "destinationAddressPrefix", "sourcePortRange", "sourceAddressPrefix"):
            self.assertExposed(self.audit_pair(**{field: None}))

    def test_fields_missing_from_an_allow_are_taken_as_the_widest(self):
        no_destination = {"destinationAddressPrefix": None}
        self.assertExposed(self.audit_pair(no_destination, destinationAddressPrefix="10.0.0.4"))
        self.assertExposed(self.audit_pair({"sourcePortRange": None}, sourcePortRange="1000"))
        self.assertEqual(self.audit_pair({**no_destination, "sourcePortRange": None, "protocol": None}), [])

    def test_partial_denies_on_different_dimensions_are_not_combined(self):
        allow = {"destinationAddressPrefix": "", "destinationAddressPrefixes": ["10.0.0.4", "10.0.0.5"]}
        denies = [{"destinationAddressPrefix": a} for a in ("10.0.0.4", "10.0.0.5")]
        self.assertExposed(self.audit_pair(allow, *denies))

    def test_full_deny_cancels_the_allow(self):
        self.assertEqual(self.audit_pair(protocol="*", destinationPortRange="*"), [])

    def test_full_deny_with_a_later_priority_does_not_cancel(self):
        self.assertExposed(self.audit_pair(priority=300, protocol="*"))


class TestNsgAllowProtocol(unittest.TestCase):
    """SSH is TCP; RDP is TCP and UDP. Other Allows do not open them."""

    def exposed(self, protocol, ports, **overrides):
        """The admin ports reported for one Allow, e.g. "22,3389", or ""."""
        allow = rule(protocol=protocol, destinationPortRange=ports, **overrides)
        findings = audit.audit_nsgs(nsg(allow))
        return findings[0]["detail"].split("allows ")[1].split(" from")[0] if findings else ""

    def test_udp_icmp_esp_and_ah_do_not_open_ssh(self):
        for protocol in ("Udp", "Icmp", "Esp", "Ah"):
            self.assertEqual(self.exposed(protocol, "22"), "", protocol)

    def test_udp_still_opens_rdp(self):
        self.assertEqual(self.exposed("Udp", "3389"), "3389")

    def test_icmp_esp_and_ah_do_not_open_rdp(self):
        for protocol in ("Icmp", "Esp", "Ah"):
            self.assertEqual(self.exposed(protocol, "3389"), "", protocol)

    def test_udp_on_all_ports_reports_only_rdp(self):
        self.assertEqual(self.exposed("Udp", "0-65535"), "3389")

    def test_tcp_and_any_protocol_open_both(self):
        for protocol in ("Tcp", "*"):
            self.assertEqual(self.exposed(protocol, "0-65535"), "22,3389", protocol)

    def test_protocol_case_does_not_matter(self):
        for protocol in ("udp", "UDP", "icmp", "ICMP", "esp", "AH"):
            self.assertEqual(self.exposed(protocol, "22"), "", protocol)
        for protocol in ("tcp", "TCP"):
            self.assertEqual(self.exposed(protocol, "22"), "22", protocol)

    def test_missing_or_unknown_protocol_is_reported(self):
        for protocol in (None, "", "Sctp", "6"):
            self.assertEqual(self.exposed(protocol, "0-65535"), "22,3389", repr(protocol))

    def test_allow_without_a_priority_still_depends_on_protocol(self):
        self.assertEqual(self.exposed("Udp", "22", priority=None), "")
        self.assertEqual(self.exposed("Tcp", "22", priority=None), "22")


class TestStorageDefaults(unittest.TestCase):
    def test_null_shared_key_and_blob_access_are_not_treated_as_safe(self):
        found = types(audit.audit_storage([hardened_storage(allowSharedKeyAccess=None, allowBlobPublicAccess=None)]))
        self.assertIn("storage_shared_key_enabled", found)
        self.assertIn("storage_anonymous_blob_access", found)

    def test_missing_fields_are_reported_as_unverified_not_silently_passed(self):
        findings = audit.audit_storage([{"name": "s", "kind": "StorageV2"}])
        self.assertIn("storage_tls_unverified", types(findings))
        self.assertIn("storage_public_network_unverified", types(findings))

    def test_explicit_safe_values_still_pass(self):
        self.assertEqual(audit.audit_storage([hardened_storage()]), [])


class TestRbacScopes(unittest.TestCase):
    def role(self, name, scope):
        return audit.audit_role_assignments(
            [{"principalName": "p", "roleDefinitionName": name, "scope": scope}]
        )

    def test_owner_at_management_group_is_flagged(self):
        findings = self.role("Owner", "/providers/Microsoft.Management/managementGroups/mg-root")
        self.assertEqual(types(findings), ["broad_rbac_management_group_scope"])

    def test_owner_at_root_scope_is_flagged(self):
        self.assertEqual(len(self.role("Owner", "/")), 1)

    def test_user_access_administrator_is_flagged_and_explained(self):
        findings = self.role("User Access Administrator", SUB)
        self.assertEqual(types(findings), ["broad_rbac_subscription_scope"])
        self.assertIn("grant any role", findings[0]["reason"])

    def test_owner_on_a_resource_group_is_not_flagged(self):
        self.assertEqual(self.role("Owner", SUB + "/resourceGroups/rg-lab"), [])

    def test_contributor_at_subscription_scope_is_still_flagged(self):
        self.assertEqual(len(self.role("Contributor", SUB)), 1)


class TestInputHandling(unittest.TestCase):
    def run_cli(self, payload):
        import contextlib
        import io
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "export.json"
            path.write_text(json.dumps(payload))
            out, err = io.StringIO(), io.StringIO()
            argv = ["audit_azure.py", str(path)]
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                old, audit.sys.argv = audit.sys.argv, argv
                try:
                    code = audit.main()
                finally:
                    audit.sys.argv = old
            return code, out.getvalue(), err.getvalue()

    def test_empty_export_is_an_error_not_no_findings(self):
        code, out, err = self.run_cli([])
        self.assertEqual(code, 2)
        self.assertNotIn("No findings", out)
        self.assertIn("nothing was audited", err)

    def test_unrecognised_items_are_an_error_not_no_findings(self):
        code, out, _ = self.run_cli([{"foo": "bar"}])
        self.assertEqual(code, 2)
        self.assertNotIn("No findings", out)

    def test_partially_recognised_input_warns_but_still_audits(self):
        code, out, err = self.run_cli([hardened_storage(), {"foo": "bar"}])
        self.assertEqual(code, 0)
        self.assertIn("1 item(s) were not recognized", err)
        self.assertIn("No findings", out)

    def test_split_internet_sources_are_a_cli_finding(self):
        item = nsg(
            rule(
                sourceAddressPrefix=None,
                sourceAddressPrefixes=["0.0.0.0/1", "128.0.0.0/1"],
            )
        )[0]
        code, out, _ = self.run_cli(item)
        self.assertEqual(code, 1)
        self.assertIn("1 finding(s)", out)
        self.assertIn("nsg-test/r", out)
        self.assertIn("cover the IPv4 internet", out)


class TestHalfInternetLimit(unittest.TestCase):
    """Documented limit: one half of the internet is not reported by the audit.

    scripts/validate_params.py is what refuses it before a deployment.
    """

    def sample(self):
        path = EVIDENCE / "sample-nsg-half-internet.json"
        return audit.json.loads(path.read_text(encoding="utf-8"))

    def test_one_half_has_no_finding(self):
        self.assertEqual(audit.audit_files([str(EVIDENCE / "sample-nsg-half-internet.json")]), [])

    def test_both_halves_are_reported(self):
        data = self.sample()
        rules = data[0]["securityRules"]
        rules.append({**rules[0], "name": "AllowSSHFromOtherHalf", "priority": 110,
                      "sourceAddressPrefix": "128.0.0.0/1"})
        self.assertEqual(
            types(audit.audit_nsgs(data)), ["nsg_admin_port_open_to_internet"] * 2)

    def test_parameter_guard_rejects_one_half(self):
        spec = importlib.util.spec_from_file_location(
            "validate_params", SCRIPT.with_name("validate_params.py"))
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        source = self.sample()[0]["securityRules"][0]["sourceAddressPrefix"]
        self.assertEqual(source, "0.0.0.0/1")
        self.assertTrue(guard.validate_admin_source_prefix(source))


if __name__ == "__main__":
    unittest.main()
