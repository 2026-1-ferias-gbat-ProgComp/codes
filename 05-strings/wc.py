data = '''
{
	"matches": [
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1351",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1351.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "When asked to both use a `.netrc` file for credentials and to follow HTTPredirects, curl could leak the password used for the first host to thefollowed-to host under certain circumstances.This flaw only manifests itself if the netrc file has an entry that matchesthe redirect target hostname but the entry either omits just the password oromits both login and password. (CVE-2024-11053)When asked to use a `.netrc` file for credentials **and** to follow HTTPredirects, curl could leak the password used for the first host to thefollowed-to host under certain circumstances.This flaw only manifests itself if the netrc file has a `default` entry thatomits both login and password. A rare circumstance. (CVE-2025-0167)predictable WebSocket maskNOTE: https://curl.se/docs/CVE-2025-10148.htmlNOTE: Fixed by: https://github.com/curl/curl/commit/84db7a9eae8468c0445b15aa806fa7fa806fa0f2 (curl-8_16_0) (CVE-2025-10148)curl's code for managing SSH connections when SFTP was done using the wolfSSH powered backend was flawed and missed host verification mechanisms.This prevents curl from detecting MITM attackers and more. (CVE-2025-10966)Out of bounds read for cookie pathNOTE: https://curl.se/docs/CVE-2025-9086.htmlNOTE: Introduced with: https://github.com/curl/curl/commit/f24dc09d209a2f91ca38d854f0c15ad93f3d7e2d (curl-7_31_0)NOTE: Fixed by: https://github.com/curl/curl/commit/c6ae07c6a541e0e96d0040afb62b45dd37711300 (rc-8_16_0-1) (CVE-2025-9086)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2024-11053",
						"epss": 0.00731,
						"percentile": 0.72196,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-0167",
						"epss": 0.0016,
						"percentile": 0.37417,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-10148",
						"epss": 0.00085,
						"percentile": 0.25162,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-9086",
						"epss": 0.00032,
						"percentile": 0.08709,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-10966",
						"epss": 0.0002,
						"percentile": 0.04366,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"8.15.0-4.amzn2023.0.1"
					],
					"state": "fixed",
					"available": [
						{
							"version": "8.15.0-4.amzn2023.0.1",
							"date": "2026-01-07",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.3655
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2024-11053",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2024-11053",
					"namespace": "nvd:cpe",
					"severity": "Low",
					"urls": [
						"https://curl.se/docs/CVE-2024-11053.html",
						"https://curl.se/docs/CVE-2024-11053.json",
						"https://hackerone.com/reports/2829063",
						"http://www.openwall.com/lists/oss-security/2024/12/11/1",
						"https://security.netapp.com/advisory/ntap-20250124-0012/",
						"https://security.netapp.com/advisory/ntap-20250131-0003/",
						"https://security.netapp.com/advisory/ntap-20250131-0004/"
					],
					"description": "When asked to both use a `.netrc` file for credentials and to follow HTTP\nredirects, curl could leak the password used for the first host to the\nfollowed-to host under certain circumstances.\n\nThis flaw only manifests itself if the netrc file has an entry that matches\nthe redirect target hostname but the entry either omits just the password or\nomits both login and password.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 3.4,
								"exploitabilityScore": 1.7,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2024-11053",
							"epss": 0.00731,
							"percentile": 0.72196,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-0167",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-0167",
					"namespace": "nvd:cpe",
					"severity": "Low",
					"urls": [
						"https://curl.se/docs/CVE-2025-0167.html",
						"https://curl.se/docs/CVE-2025-0167.json",
						"https://hackerone.com/reports/2917232",
						"https://security.netapp.com/advisory/ntap-20250306-0008/"
					],
					"description": "When asked to use a `.netrc` file for credentials **and** to follow HTTP\nredirects, curl could leak the password used for the first host to the\nfollowed-to host under certain circumstances.\n\nThis flaw only manifests itself if the netrc file has a `default` entry that\nomits both login and password. A rare circumstance.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 3.4,
								"exploitabilityScore": 1.7,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-0167",
							"epss": 0.0016,
							"percentile": 0.37417,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-10148",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-10148",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://curl.se/docs/CVE-2025-10148.html",
						"https://curl.se/docs/CVE-2025-10148.json",
						"https://hackerone.com/reports/3330839",
						"http://www.openwall.com/lists/oss-security/2025/09/10/2",
						"http://www.openwall.com/lists/oss-security/2025/09/10/3",
						"http://www.openwall.com/lists/oss-security/2025/09/10/4"
					],
					"description": "curl's websocket code did not update the 32 bit mask pattern for each new\n outgoing frame as the specification says. Instead it used a fixed mask that\npersisted and was used throughout the entire connection.\n\nA predictable mask pattern allows for a malicious server to induce traffic\nbetween the two communicating parties that could be interpreted by an involved\nproxy (configured or transparent) as genuine, real, HTTP traffic with content\nand thereby poison its cache. That cached poisoned content could then be\nserved to all users of that proxy.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-10148",
							"epss": 0.00085,
							"percentile": 0.25162,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-10966",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-10966",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://curl.se/docs/CVE-2025-10966.html",
						"https://curl.se/docs/CVE-2025-10966.json",
						"https://hackerone.com/reports/3355218",
						"http://www.openwall.com/lists/oss-security/2025/11/05/2"
					],
					"description": "curl's code for managing SSH connections when SFTP was done using the wolfSSH\npowered backend was flawed and missed host verification mechanisms.\n\nThis prevents curl from detecting MITM attackers and more.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 4.3,
								"exploitabilityScore": 2.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-10966",
							"epss": 0.0002,
							"percentile": 0.04366,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-9086",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-9086",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://curl.se/docs/CVE-2025-9086.html",
						"https://curl.se/docs/CVE-2025-9086.json",
						"https://hackerone.com/reports/3294999",
						"http://www.openwall.com/lists/oss-security/2025/09/10/1",
						"https://lists.debian.org/debian-lts-announce/2026/01/msg00002.html"
					],
					"description": "1. A cookie is set using the `secure` keyword for `https://target` \n 2. curl is redirected to or otherwise made to speak with `http://target` (same \n   hostname, but using clear text HTTP) using the same cookie set \n 3. The same cookie name is set - but with just a slash as path (`path=\\\"/\\\",`).\n   Since this site is not secure, the cookie *should* just be ignored.\n4. A bug in the path comparison logic makes curl read outside a heap buffer\n   boundary\n\nThe bug either causes a crash or it potentially makes the comparison come to\nthe wrong conclusion and lets the clear-text site override the contents of the\nsecure cookie, contrary to expectations and depending on the memory contents\nimmediately following the single-byte allocation that holds the path.\n\nThe presumed and correct behavior would be to plainly ignore the second set of\nthe cookie since it was already set as secure on a secure host so overriding\nit on an insecure host should not be okay.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-9086",
							"epss": 0.00032,
							"percentile": 0.08709,
							"date": "2026-01-16"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "curl-minimal",
							"version": "0:8.11.1-4.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1351",
						"versionConstraint": "< 8.15.0-4.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.15.0-4.amzn2023.0.1"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "curl",
							"version": "8.11.1-4.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1351",
						"versionConstraint": "< 8.15.0-4.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.15.0-4.amzn2023.0.1"
					}
				}
			],
			"artifact": {
				"id": "c47bdb31cff84b87",
				"name": "curl-minimal",
				"version": "8.11.1-4.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"curl"
				],
				"cpes": [
					"cpe:2.3:a:curl-minimal:curl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl-minimal:curl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl_minimal:curl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl_minimal:curl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:curl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:curl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl:curl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl:curl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/curl-minimal@8.11.1-4.amzn2023.0.1?arch=aarch64&distro=amzn-2023&upstream=curl-8.11.1-4.amzn2023.0.1.src.rpm",
				"upstreams": [
					{
						"name": "curl",
						"version": "8.11.1-4.amzn2023.0.1"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1351",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1351.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "When asked to both use a `.netrc` file for credentials and to follow HTTPredirects, curl could leak the password used for the first host to thefollowed-to host under certain circumstances.This flaw only manifests itself if the netrc file has an entry that matchesthe redirect target hostname but the entry either omits just the password oromits both login and password. (CVE-2024-11053)When asked to use a `.netrc` file for credentials **and** to follow HTTPredirects, curl could leak the password used for the first host to thefollowed-to host under certain circumstances.This flaw only manifests itself if the netrc file has a `default` entry thatomits both login and password. A rare circumstance. (CVE-2025-0167)predictable WebSocket maskNOTE: https://curl.se/docs/CVE-2025-10148.htmlNOTE: Fixed by: https://github.com/curl/curl/commit/84db7a9eae8468c0445b15aa806fa7fa806fa0f2 (curl-8_16_0) (CVE-2025-10148)curl's code for managing SSH connections when SFTP was done using the wolfSSH powered backend was flawed and missed host verification mechanisms.This prevents curl from detecting MITM attackers and more. (CVE-2025-10966)Out of bounds read for cookie pathNOTE: https://curl.se/docs/CVE-2025-9086.htmlNOTE: Introduced with: https://github.com/curl/curl/commit/f24dc09d209a2f91ca38d854f0c15ad93f3d7e2d (curl-7_31_0)NOTE: Fixed by: https://github.com/curl/curl/commit/c6ae07c6a541e0e96d0040afb62b45dd37711300 (rc-8_16_0-1) (CVE-2025-9086)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2024-11053",
						"epss": 0.00731,
						"percentile": 0.72196,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-0167",
						"epss": 0.0016,
						"percentile": 0.37417,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-10148",
						"epss": 0.00085,
						"percentile": 0.25162,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-9086",
						"epss": 0.00032,
						"percentile": 0.08709,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-10966",
						"epss": 0.0002,
						"percentile": 0.04366,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"8.15.0-4.amzn2023.0.1"
					],
					"state": "fixed",
					"available": [
						{
							"version": "8.15.0-4.amzn2023.0.1",
							"date": "2026-01-07",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.3655
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2024-11053",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2024-11053",
					"namespace": "nvd:cpe",
					"severity": "Low",
					"urls": [
						"https://curl.se/docs/CVE-2024-11053.html",
						"https://curl.se/docs/CVE-2024-11053.json",
						"https://hackerone.com/reports/2829063",
						"http://www.openwall.com/lists/oss-security/2024/12/11/1",
						"https://security.netapp.com/advisory/ntap-20250124-0012/",
						"https://security.netapp.com/advisory/ntap-20250131-0003/",
						"https://security.netapp.com/advisory/ntap-20250131-0004/"
					],
					"description": "When asked to both use a `.netrc` file for credentials and to follow HTTP\nredirects, curl could leak the password used for the first host to the\nfollowed-to host under certain circumstances.\n\nThis flaw only manifests itself if the netrc file has an entry that matches\nthe redirect target hostname but the entry either omits just the password or\nomits both login and password.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 3.4,
								"exploitabilityScore": 1.7,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2024-11053",
							"epss": 0.00731,
							"percentile": 0.72196,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-0167",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-0167",
					"namespace": "nvd:cpe",
					"severity": "Low",
					"urls": [
						"https://curl.se/docs/CVE-2025-0167.html",
						"https://curl.se/docs/CVE-2025-0167.json",
						"https://hackerone.com/reports/2917232",
						"https://security.netapp.com/advisory/ntap-20250306-0008/"
					],
					"description": "When asked to use a `.netrc` file for credentials **and** to follow HTTP\nredirects, curl could leak the password used for the first host to the\nfollowed-to host under certain circumstances.\n\nThis flaw only manifests itself if the netrc file has a `default` entry that\nomits both login and password. A rare circumstance.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 3.4,
								"exploitabilityScore": 1.7,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-0167",
							"epss": 0.0016,
							"percentile": 0.37417,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-10148",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-10148",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://curl.se/docs/CVE-2025-10148.html",
						"https://curl.se/docs/CVE-2025-10148.json",
						"https://hackerone.com/reports/3330839",
						"http://www.openwall.com/lists/oss-security/2025/09/10/2",
						"http://www.openwall.com/lists/oss-security/2025/09/10/3",
						"http://www.openwall.com/lists/oss-security/2025/09/10/4"
					],
					"description": "curl's websocket code did not update the 32 bit mask pattern for each new\n outgoing frame as the specification says. Instead it used a fixed mask that\npersisted and was used throughout the entire connection.\n\nA predictable mask pattern allows for a malicious server to induce traffic\nbetween the two communicating parties that could be interpreted by an involved\nproxy (configured or transparent) as genuine, real, HTTP traffic with content\nand thereby poison its cache. That cached poisoned content could then be\nserved to all users of that proxy.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-10148",
							"epss": 0.00085,
							"percentile": 0.25162,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-10966",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-10966",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://curl.se/docs/CVE-2025-10966.html",
						"https://curl.se/docs/CVE-2025-10966.json",
						"https://hackerone.com/reports/3355218",
						"http://www.openwall.com/lists/oss-security/2025/11/05/2"
					],
					"description": "curl's code for managing SSH connections when SFTP was done using the wolfSSH\npowered backend was flawed and missed host verification mechanisms.\n\nThis prevents curl from detecting MITM attackers and more.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 4.3,
								"exploitabilityScore": 2.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-10966",
							"epss": 0.0002,
							"percentile": 0.04366,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-9086",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-9086",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://curl.se/docs/CVE-2025-9086.html",
						"https://curl.se/docs/CVE-2025-9086.json",
						"https://hackerone.com/reports/3294999",
						"http://www.openwall.com/lists/oss-security/2025/09/10/1",
						"https://lists.debian.org/debian-lts-announce/2026/01/msg00002.html"
					],
					"description": "1. A cookie is set using the `secure` keyword for `https://target` \n 2. curl is redirected to or otherwise made to speak with `http://target` (same \n   hostname, but using clear text HTTP) using the same cookie set \n 3. The same cookie name is set - but with just a slash as path (`path=\\\"/\\\",`).\n   Since this site is not secure, the cookie *should* just be ignored.\n4. A bug in the path comparison logic makes curl read outside a heap buffer\n   boundary\n\nThe bug either causes a crash or it potentially makes the comparison come to\nthe wrong conclusion and lets the clear-text site override the contents of the\nsecure cookie, contrary to expectations and depending on the memory contents\nimmediately following the single-byte allocation that holds the path.\n\nThe presumed and correct behavior would be to plainly ignore the second set of\nthe cookie since it was already set as secure on a secure host so overriding\nit on an insecure host should not be okay.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-9086",
							"epss": 0.00032,
							"percentile": 0.08709,
							"date": "2026-01-16"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "libcurl-minimal",
							"version": "0:8.11.1-4.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1351",
						"versionConstraint": "< 8.15.0-4.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.15.0-4.amzn2023.0.1"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "curl",
							"version": "8.11.1-4.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1351",
						"versionConstraint": "< 8.15.0-4.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.15.0-4.amzn2023.0.1"
					}
				}
			],
			"artifact": {
				"id": "b8ae6614b32b272a",
				"name": "libcurl-minimal",
				"version": "8.11.1-4.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"curl"
				],
				"cpes": [
					"cpe:2.3:a:libcurl-minimal:libcurl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl-minimal:libcurl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl_minimal:libcurl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl_minimal:libcurl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:libcurl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:libcurl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl:libcurl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl:libcurl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/libcurl-minimal@8.11.1-4.amzn2023.0.1?arch=aarch64&distro=amzn-2023&upstream=curl-8.11.1-4.amzn2023.0.1.src.rpm",
				"upstreams": [
					{
						"name": "curl",
						"version": "8.11.1-4.amzn2023.0.1"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1349",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1349.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "High",
				"urls": [],
				"description": "Buffer underflow on Glib through glib/gvariant via bytestring_parse() or string_parse() leads to OOB Write. (CVE-2025-14087)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-14087",
						"epss": 0.00282,
						"percentile": 0.51225,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-14087",
						"cwe": "CWE-190",
						"source": "secalert@redhat.com",
						"type": "Primary"
					}
				],
				"fix": {
					"versions": [
						"2.82.2-769.amzn2023"
					],
					"state": "fixed",
					"available": [
						{
							"version": "2.82.2-769.amzn2023",
							"date": "2026-01-07",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.21150000000000003
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-14087",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-14087",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://access.redhat.com/security/cve/CVE-2025-14087",
						"https://bugzilla.redhat.com/show_bug.cgi?id=2419093"
					],
					"description": "A flaw was found in GLib (Gnome Lib). This vulnerability allows a remote attacker to cause heap corruption, leading to a denial of service or potential code execution via a buffer-underflow in the GVariant parser when processing maliciously crafted input strings.",
					"cvss": [
						{
							"source": "secalert@redhat.com",
							"type": "Primary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
							"metrics": {
								"baseScore": 5.6,
								"exploitabilityScore": 2.3,
								"impactScore": 3.4
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-14087",
							"epss": 0.00282,
							"percentile": 0.51225,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-14087",
							"cwe": "CWE-190",
							"source": "secalert@redhat.com",
							"type": "Primary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "glib2",
							"version": "0:2.82.2-766.amzn2023"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1349",
						"versionConstraint": "< 2.82.2-769.amzn2023 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.82.2-769.amzn2023"
					}
				}
			],
			"artifact": {
				"id": "05c920c8db1ab96f",
				"name": "glib2",
				"version": "2.82.2-766.amzn2023",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"LGPL-2.1-or-later"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:glib2:2.82.2-766.amzn2023:*:*:*:*:*:*:*",
					"cpe:2.3:a:glib2:glib2:2.82.2-766.amzn2023:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/glib2@2.82.2-766.amzn2023?arch=aarch64&distro=amzn-2023&upstream=glib2-2.82.2-766.amzn2023.src.rpm",
				"upstreams": [],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1196",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1196.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "High",
				"urls": [],
				"description": "libexpat in Expat before 2.7.2 allows attackers to trigger large dynamic memory allocations via a small document that is submitted for parsing. (CVE-2025-59375)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-59375",
						"epss": 0.00169,
						"percentile": 0.38578,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-59375",
						"cwe": "CWE-770",
						"source": "cve@mitre.org",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"2.6.3-1.amzn2023.0.3"
					],
					"state": "fixed",
					"available": [
						{
							"version": "2.6.3-1.amzn2023.0.3",
							"date": "2025-09-29",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.12675
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-59375",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-59375",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://github.com/libexpat/libexpat/blob/676a4c531ec768732fac215da9730b5f50fbd2bf/expat/Changes#L45-L74",
						"https://github.com/libexpat/libexpat/blob/R_2_7_2/expat/Changes",
						"https://github.com/libexpat/libexpat/issues/1018",
						"https://github.com/libexpat/libexpat/pull/1034",
						"https://issues.oss-fuzz.com/issues/439133977",
						"http://www.openwall.com/lists/oss-security/2025/09/16/2"
					],
					"description": "libexpat in Expat before 2.7.2 allows attackers to trigger large dynamic memory allocations via a small document that is submitted for parsing.",
					"cvss": [
						{
							"source": "cve@mitre.org",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-59375",
							"epss": 0.00169,
							"percentile": 0.38578,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-59375",
							"cwe": "CWE-770",
							"source": "cve@mitre.org",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "expat",
							"version": "0:2.6.3-1.amzn2023.0.2"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1196",
						"versionConstraint": "< 2.6.3-1.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.6.3-1.amzn2023.0.3"
					}
				}
			],
			"artifact": {
				"id": "907e4681bde984e3",
				"name": "expat",
				"version": "2.6.3-1.amzn2023.0.2",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"MIT"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:expat:2.6.3-1.amzn2023.0.2:*:*:*:*:*:*:*",
					"cpe:2.3:a:expat:expat:2.6.3-1.amzn2023.0.2:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/expat@2.6.3-1.amzn2023.0.2?arch=aarch64&distro=amzn-2023&upstream=expat-2.6.3-1.amzn2023.0.2.src.rpm",
				"upstreams": [],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1237",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1237.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "The 'zipfile' module would not check the validity of the ZIP64 End of Central Directory (EOCD) Locator record offset value would not be used to locate the ZIP64 EOCD record, instead the ZIP64 EOCD record would be assumed to be the previous record in the ZIP archive. This could be abused to create ZIP archives that are handled differently by the 'zipfile' modulecompared to other ZIP implementations.Remediation maintains this behavior, but checks that the offset specified in the ZIP64 EOCD Locator record matches the expected value. (CVE-2025-8291)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-8291",
						"epss": 0.00127,
						"percentile": 0.32742,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-8291",
						"cwe": "CWE-1285",
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"3.9.24-1.amzn2023.0.3"
					],
					"state": "fixed",
					"available": [
						{
							"version": "3.9.24-1.amzn2023.0.3",
							"date": "2025-10-27",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.0635
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-8291",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-8291",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/python/cpython/commit/162997bb70e067668c039700141770687bc8f267",
						"https://github.com/python/cpython/commit/1d29afb0d6218aa8fb5e1e4a6133a4778d89bb46",
						"https://github.com/python/cpython/commit/333d4a6f4967d3ace91492a39ededbcf3faa76a6",
						"https://github.com/python/cpython/commit/76437ac248ad8ca44e9bf697b02b1e2241df2196",
						"https://github.com/python/cpython/commit/8392b2f0d35678407d9ce7d95655a5b77de161b4",
						"https://github.com/python/cpython/commit/bca11ae7d575d87ed93f5dd6a313be6246e3e388",
						"https://github.com/python/cpython/commit/d11e69d6203080e3ec450446bfed0516727b85c3",
						"https://github.com/python/cpython/issues/139700",
						"https://github.com/python/cpython/pull/139702",
						"https://mail.python.org/archives/list/security-announce@python.org/thread/QECOPWMTH4VPPJAXAH2BGTA4XADOP62G/",
						"https://github.com/google/security-research/security/advisories/GHSA-hhv7-p4pg-wm6p",
						"https://github.com/psf/advisory-database/blob/main/advisories/python/PSF-2025-12.json"
					],
					"description": "The 'zipfile' module would not check the validity of the ZIP64 End of\nCentral Directory (EOCD) Locator record offset value would not be used to\nlocate the ZIP64 EOCD record, instead the ZIP64 EOCD record would be\nassumed to be the previous record in the ZIP archive. This could be abused\nto create ZIP archives that are handled differently by the 'zipfile' module\ncompared to other ZIP implementations.\n\n\nRemediation maintains this behavior, but checks that the offset specified\nin the ZIP64 EOCD Locator record matches the expected value.",
					"cvss": [
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
							"metrics": {
								"baseScore": 4.3,
								"exploitabilityScore": 2.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-8291",
							"epss": 0.00127,
							"percentile": 0.32742,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-8291",
							"cwe": "CWE-1285",
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3",
							"version": "0:3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1237",
						"versionConstraint": "< 3.9.24-1.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.24-1.amzn2023.0.3"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3.9",
							"version": "3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1237",
						"versionConstraint": "< 3.9.24-1.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.24-1.amzn2023.0.3"
					}
				}
			],
			"artifact": {
				"id": "53142fbc22afa0ee",
				"name": "python3",
				"version": "3.9.23-1.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"Python"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:python3:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/python3@3.9.23-1.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=python3.9-3.9.23-1.amzn2023.0.3.src.rpm",
				"upstreams": [
					{
						"name": "python3.9",
						"version": "3.9.23-1.amzn2023.0.3"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1237",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1237.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "The 'zipfile' module would not check the validity of the ZIP64 End of Central Directory (EOCD) Locator record offset value would not be used to locate the ZIP64 EOCD record, instead the ZIP64 EOCD record would be assumed to be the previous record in the ZIP archive. This could be abused to create ZIP archives that are handled differently by the 'zipfile' modulecompared to other ZIP implementations.Remediation maintains this behavior, but checks that the offset specified in the ZIP64 EOCD Locator record matches the expected value. (CVE-2025-8291)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-8291",
						"epss": 0.00127,
						"percentile": 0.32742,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-8291",
						"cwe": "CWE-1285",
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"3.9.24-1.amzn2023.0.3"
					],
					"state": "fixed",
					"available": [
						{
							"version": "3.9.24-1.amzn2023.0.3",
							"date": "2025-10-27",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.0635
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-8291",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-8291",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/python/cpython/commit/162997bb70e067668c039700141770687bc8f267",
						"https://github.com/python/cpython/commit/1d29afb0d6218aa8fb5e1e4a6133a4778d89bb46",
						"https://github.com/python/cpython/commit/333d4a6f4967d3ace91492a39ededbcf3faa76a6",
						"https://github.com/python/cpython/commit/76437ac248ad8ca44e9bf697b02b1e2241df2196",
						"https://github.com/python/cpython/commit/8392b2f0d35678407d9ce7d95655a5b77de161b4",
						"https://github.com/python/cpython/commit/bca11ae7d575d87ed93f5dd6a313be6246e3e388",
						"https://github.com/python/cpython/commit/d11e69d6203080e3ec450446bfed0516727b85c3",
						"https://github.com/python/cpython/issues/139700",
						"https://github.com/python/cpython/pull/139702",
						"https://mail.python.org/archives/list/security-announce@python.org/thread/QECOPWMTH4VPPJAXAH2BGTA4XADOP62G/",
						"https://github.com/google/security-research/security/advisories/GHSA-hhv7-p4pg-wm6p",
						"https://github.com/psf/advisory-database/blob/main/advisories/python/PSF-2025-12.json"
					],
					"description": "The 'zipfile' module would not check the validity of the ZIP64 End of\nCentral Directory (EOCD) Locator record offset value would not be used to\nlocate the ZIP64 EOCD record, instead the ZIP64 EOCD record would be\nassumed to be the previous record in the ZIP archive. This could be abused\nto create ZIP archives that are handled differently by the 'zipfile' module\ncompared to other ZIP implementations.\n\n\nRemediation maintains this behavior, but checks that the offset specified\nin the ZIP64 EOCD Locator record matches the expected value.",
					"cvss": [
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
							"metrics": {
								"baseScore": 4.3,
								"exploitabilityScore": 2.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-8291",
							"epss": 0.00127,
							"percentile": 0.32742,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-8291",
							"cwe": "CWE-1285",
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3-libs",
							"version": "0:3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1237",
						"versionConstraint": "< 3.9.24-1.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.24-1.amzn2023.0.3"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3.9",
							"version": "3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1237",
						"versionConstraint": "< 3.9.24-1.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.24-1.amzn2023.0.3"
					}
				}
			],
			"artifact": {
				"id": "cf6bc97c27b835db",
				"name": "python3-libs",
				"version": "3.9.23-1.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"Python"
				],
				"cpes": [
					"cpe:2.3:a:python3-libs:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3-libs:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_libs:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_libs:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/python3-libs@3.9.23-1.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=python3.9-3.9.23-1.amzn2023.0.3.src.rpm",
				"upstreams": [
					{
						"name": "python3.9",
						"version": "3.9.23-1.amzn2023.0.3"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1325",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1325.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "When building nested elements using xml.dom.minidom methods such as appendChild() that have a dependency on _clear_id_cache() the algorithm is quadratic. Availability can be impacted when building excessively nested documents. (CVE-2025-12084)When loading a plist file, the plistlib module reads data in size specified by the file itself, meaning a malicious file can cause OOM and DoS issues (CVE-2025-13837)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-12084",
						"epss": 0.00117,
						"percentile": 0.31313,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-13837",
						"epss": 0.00013,
						"percentile": 0.01635,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-12084",
						"cwe": "CWE-407",
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary"
					},
					{
						"cve": "CVE-2025-13837",
						"cwe": "CWE-400",
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"3.9.25-1.amzn2023.0.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "3.9.25-1.amzn2023.0.2",
							"date": "2026-01-07",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.0585
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-12084",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-12084",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/python/cpython/commit/027f21e417b26eed4505ac2db101a4352b7c51a0",
						"https://github.com/python/cpython/commit/08d8e18ad81cd45bc4a27d6da478b51ea49486e4",
						"https://github.com/python/cpython/commit/27648a1818749ef44c420afe6173af6868715437",
						"https://github.com/python/cpython/commit/41f468786762348960486c166833a218a0a436af",
						"https://github.com/python/cpython/commit/57937a8e5e293f0dcba5115f7b7a11b1e0c9a273",
						"https://github.com/python/cpython/commit/8d2d7bb2e754f8649a68ce4116271a4932f76907",
						"https://github.com/python/cpython/commit/9c9dda6625a2a90d2a06c657eee021d6be19842d",
						"https://github.com/python/cpython/commit/a696ba8b4d42fd632afc9bc88ad830a2e4cceed8",
						"https://github.com/python/cpython/commit/ddcd2acd85d891a53e281c773b3093f9db953964",
						"https://github.com/python/cpython/commit/e91c11449cad34bac3ea55ee09ca557691d92b53",
						"https://github.com/python/cpython/issues/142145",
						"https://github.com/python/cpython/pull/142146"
					],
					"description": "When building nested elements using xml.dom.minidom methods such as appendChild() that have a dependency on _clear_id_cache() the algorithm is quadratic. Availability can be impacted when building excessively nested documents.",
					"cvss": [
						{
							"source": "nvd@nist.gov",
							"type": "Primary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						},
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 6.3
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-12084",
							"epss": 0.00117,
							"percentile": 0.31313,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-12084",
							"cwe": "CWE-407",
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary"
						}
					]
				},
				{
					"id": "CVE-2025-13837",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-13837",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/python/cpython/commit/5a8b19677d818fb41ee55f310233772e15aa1a2b",
						"https://github.com/python/cpython/commit/694922cf40aa3a28f898b5f5ee08b71b4922df70",
						"https://github.com/python/cpython/commit/71fa8eb8233b37f16c88b6e3e583b461b205d1ba",
						"https://github.com/python/cpython/commit/b64441e4852383645af5b435411a6f849dd1b4cb",
						"https://github.com/python/cpython/issues/119342",
						"https://github.com/python/cpython/pull/119343",
						"https://mail.python.org/archives/list/security-announce@python.org/thread/2X5IBCJXRQAZ5PSERLHMSJFBHFR3QM2C/"
					],
					"description": "When loading a plist file, the plistlib module reads data in size specified by the file itself, meaning a malicious file can cause OOM and DoS issues",
					"cvss": [
						{
							"source": "nvd@nist.gov",
							"type": "Primary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 5.5,
								"exploitabilityScore": 1.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						},
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:L/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 2.1
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-13837",
							"epss": 0.00013,
							"percentile": 0.01635,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-13837",
							"cwe": "CWE-400",
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3",
							"version": "0:3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1325",
						"versionConstraint": "< 3.9.25-1.amzn2023.0.2 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.25-1.amzn2023.0.2"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3.9",
							"version": "3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1325",
						"versionConstraint": "< 3.9.25-1.amzn2023.0.2 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.25-1.amzn2023.0.2"
					}
				}
			],
			"artifact": {
				"id": "53142fbc22afa0ee",
				"name": "python3",
				"version": "3.9.23-1.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"Python"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:python3:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/python3@3.9.23-1.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=python3.9-3.9.23-1.amzn2023.0.3.src.rpm",
				"upstreams": [
					{
						"name": "python3.9",
						"version": "3.9.23-1.amzn2023.0.3"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1325",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1325.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "When building nested elements using xml.dom.minidom methods such as appendChild() that have a dependency on _clear_id_cache() the algorithm is quadratic. Availability can be impacted when building excessively nested documents. (CVE-2025-12084)When loading a plist file, the plistlib module reads data in size specified by the file itself, meaning a malicious file can cause OOM and DoS issues (CVE-2025-13837)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-12084",
						"epss": 0.00117,
						"percentile": 0.31313,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-13837",
						"epss": 0.00013,
						"percentile": 0.01635,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-12084",
						"cwe": "CWE-407",
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary"
					},
					{
						"cve": "CVE-2025-13837",
						"cwe": "CWE-400",
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"3.9.25-1.amzn2023.0.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "3.9.25-1.amzn2023.0.2",
							"date": "2026-01-07",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.0585
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-12084",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-12084",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/python/cpython/commit/027f21e417b26eed4505ac2db101a4352b7c51a0",
						"https://github.com/python/cpython/commit/08d8e18ad81cd45bc4a27d6da478b51ea49486e4",
						"https://github.com/python/cpython/commit/27648a1818749ef44c420afe6173af6868715437",
						"https://github.com/python/cpython/commit/41f468786762348960486c166833a218a0a436af",
						"https://github.com/python/cpython/commit/57937a8e5e293f0dcba5115f7b7a11b1e0c9a273",
						"https://github.com/python/cpython/commit/8d2d7bb2e754f8649a68ce4116271a4932f76907",
						"https://github.com/python/cpython/commit/9c9dda6625a2a90d2a06c657eee021d6be19842d",
						"https://github.com/python/cpython/commit/a696ba8b4d42fd632afc9bc88ad830a2e4cceed8",
						"https://github.com/python/cpython/commit/ddcd2acd85d891a53e281c773b3093f9db953964",
						"https://github.com/python/cpython/commit/e91c11449cad34bac3ea55ee09ca557691d92b53",
						"https://github.com/python/cpython/issues/142145",
						"https://github.com/python/cpython/pull/142146"
					],
					"description": "When building nested elements using xml.dom.minidom methods such as appendChild() that have a dependency on _clear_id_cache() the algorithm is quadratic. Availability can be impacted when building excessively nested documents.",
					"cvss": [
						{
							"source": "nvd@nist.gov",
							"type": "Primary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						},
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 6.3
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-12084",
							"epss": 0.00117,
							"percentile": 0.31313,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-12084",
							"cwe": "CWE-407",
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary"
						}
					]
				},
				{
					"id": "CVE-2025-13837",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-13837",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/python/cpython/commit/5a8b19677d818fb41ee55f310233772e15aa1a2b",
						"https://github.com/python/cpython/commit/694922cf40aa3a28f898b5f5ee08b71b4922df70",
						"https://github.com/python/cpython/commit/71fa8eb8233b37f16c88b6e3e583b461b205d1ba",
						"https://github.com/python/cpython/commit/b64441e4852383645af5b435411a6f849dd1b4cb",
						"https://github.com/python/cpython/issues/119342",
						"https://github.com/python/cpython/pull/119343",
						"https://mail.python.org/archives/list/security-announce@python.org/thread/2X5IBCJXRQAZ5PSERLHMSJFBHFR3QM2C/"
					],
					"description": "When loading a plist file, the plistlib module reads data in size specified by the file itself, meaning a malicious file can cause OOM and DoS issues",
					"cvss": [
						{
							"source": "nvd@nist.gov",
							"type": "Primary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 5.5,
								"exploitabilityScore": 1.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						},
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:L/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 2.1
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-13837",
							"epss": 0.00013,
							"percentile": 0.01635,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-13837",
							"cwe": "CWE-400",
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3-libs",
							"version": "0:3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1325",
						"versionConstraint": "< 3.9.25-1.amzn2023.0.2 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.25-1.amzn2023.0.2"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3.9",
							"version": "3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1325",
						"versionConstraint": "< 3.9.25-1.amzn2023.0.2 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.25-1.amzn2023.0.2"
					}
				}
			],
			"artifact": {
				"id": "cf6bc97c27b835db",
				"name": "python3-libs",
				"version": "3.9.23-1.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"Python"
				],
				"cpes": [
					"cpe:2.3:a:python3-libs:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3-libs:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_libs:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_libs:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/python3-libs@3.9.23-1.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=python3.9-3.9.23-1.amzn2023.0.3.src.rpm",
				"upstreams": [
					{
						"name": "python3.9",
						"version": "3.9.23-1.amzn2023.0.3"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1279",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1279.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "High",
				"urls": [],
				"description": "archive/tar: unbounded allocation when parsing GNU sparse maptar.Reader did not set a maximum size on the number of sparse region data blocks in GNU tar pax 1.0 sparse files. A maliciously-crafted archive containing a large number of sparse regions could cause a Reader to read an unbounded amount of data from the archive into memory. When reading from a compressed source, a small compressed input could result in large allocations. (CVE-2025-58183)encoding/asn1: pre-allocating memory when parsing DER payload can cause memory exhaustionWhen parsing DER payloads, memories were being allocated prior to fully validating the payloads.This permits an attacker to craft a big empty DER payload to cause memory exhaustion in functions such as asn1.Unmarshal, x509.ParseCertificateRequest, and ocsp.ParseResponse. (CVE-2025-58185)net/http: lack of limit when parsing cookies can cause memory exhaustionDespite HTTP headers having a default limit of 1 MB, the number of cookies that can be parsed did not have a limit.By sending a lot of very small cookies such as \"a=;\", an attacker can make an HTTP server allocate a large amount of structs, causing large memory consumption.net/http now limits the number of cookies accepted to 3000, which can be adjusted using the httpcookiemaxnum GODEBUG option. (CVE-2025-58186)crypto/x509: panic when validating certificates with DSA public keysValidating certificate chains which contain DSA public keys can cause programsto panic, due to a interface cast that assumes they implement the Equal method.This affects programs which validate arbitrary certificate chains. (CVE-2025-58188)encoding/pem: quadratic complexity when parsing some invalid inputsDue to the design of the PEM parsing function, the processing time for someinputs scales non-linearly with respect to the size of the input.This affects programs which parse untrusted PEM inputs. (CVE-2025-61723)net/mail: excessive CPU consumption in ParseAddressThe ParseAddress function constructed domain-literal address components through repeated string concatenation. When parsing large domain-literal components, this could cause excessive CPU consumption. (CVE-2025-61725)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-47912",
						"epss": 0.00033,
						"percentile": 0.0924,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-58183",
						"epss": 0.00016,
						"percentile": 0.02599,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-58185",
						"epss": 0.00034,
						"percentile": 0.09786,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-58186",
						"epss": 0.0003,
						"percentile": 0.08193,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-58187",
						"epss": 0.00016,
						"percentile": 0.02809,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-58188",
						"epss": 0.00016,
						"percentile": 0.02809,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-58189",
						"epss": 0.0002,
						"percentile": 0.04414,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-61723",
						"epss": 0.00031,
						"percentile": 0.08471,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-61724",
						"epss": 0.00027,
						"percentile": 0.06886,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-61725",
						"epss": 0.00031,
						"percentile": 0.08471,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"2.73-1.amzn2023.0.4"
					],
					"state": "fixed",
					"available": [
						{
							"version": "2.73-1.amzn2023.0.4",
							"date": "2025-11-10",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.02475
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-47912",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-47912",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://go.dev/cl/709857",
						"https://go.dev/issue/75678",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4010",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "The Parse function permits values other than IPv6 addresses to be included in square brackets within the host component of a URL. RFC 3986 permits IPv6 addresses to be included within the host component, enclosed within square brackets. For example: \"http://[::1]/\". IPv4 addresses and hostnames must not appear within square brackets. Parse did not enforce this requirement.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-47912",
							"epss": 0.00033,
							"percentile": 0.0924,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-58183",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58183",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://go.dev/cl/709861",
						"https://go.dev/issue/75677",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4014",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "tar.Reader does not set a maximum size on the number of sparse region data blocks in GNU tar pax 1.0 sparse files. A maliciously-crafted archive containing a large number of sparse regions can cause a Reader to read an unbounded amount of data from the archive into memory. When reading from a compressed source, a small compressed input can result in large allocations.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L",
							"metrics": {
								"baseScore": 4.3,
								"exploitabilityScore": 2.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-58183",
							"epss": 0.00016,
							"percentile": 0.02599,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-58185",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58185",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://go.dev/cl/709856",
						"https://go.dev/issue/75671",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4011",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "Parsing a maliciously crafted DER payload could allocate large amounts of memory, causing memory exhaustion.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-58185",
							"epss": 0.00034,
							"percentile": 0.09786,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-58186",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58186",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://go.dev/cl/709855",
						"https://go.dev/issue/75672",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4012",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "Despite HTTP headers having a default limit of 1MB, the number of cookies that can be parsed does not have a limit. By sending a lot of very small cookies such as \"a=;\", an attacker can make an HTTP server allocate a large amount of structs, causing large memory consumption.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-58186",
							"epss": 0.0003,
							"percentile": 0.08193,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-58187",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58187",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://go.dev/cl/709854",
						"https://go.dev/issue/75681",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4007",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "Due to the design of the name constraint checking algorithm, the processing time of some inputs scale non-linearly with respect to the size of the certificate. This affects programs which validate arbitrary certificate chains.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-58187",
							"epss": 0.00016,
							"percentile": 0.02809,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-58188",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58188",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://go.dev/cl/709853",
						"https://go.dev/issue/75675",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4013",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "Validating certificate chains which contain DSA public keys can cause programs to panic, due to a interface cast that assumes they implement the Equal method. This affects programs which validate arbitrary certificate chains.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-58188",
							"epss": 0.00016,
							"percentile": 0.02809,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-58189",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58189",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://go.dev/cl/707776",
						"https://go.dev/issue/75652",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4008",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "When Conn.Handshake fails during ALPN negotiation the error contains attacker controlled information (the ALPN protocols sent by the client) which is not escaped.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-58189",
							"epss": 0.0002,
							"percentile": 0.04414,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-61723",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61723",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://go.dev/cl/709858",
						"https://go.dev/issue/75676",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4009",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "The processing time for parsing some invalid inputs scales non-linearly with respect to the size of the input. This affects programs which parse untrusted PEM inputs.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-61723",
							"epss": 0.00031,
							"percentile": 0.08471,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-61724",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61724",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://go.dev/cl/709859",
						"https://go.dev/issue/75716",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4015",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "The Reader.ReadResponse function constructs a response string through repeated string concatenation of lines. When the number of lines in a response is large, this can cause excessive CPU consumption.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
							"metrics": {
								"baseScore": 5.3,
								"exploitabilityScore": 3.9,
								"impactScore": 1.5
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-61724",
							"epss": 0.00027,
							"percentile": 0.06886,
							"date": "2026-01-16"
						}
					]
				},
				{
					"id": "CVE-2025-61725",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61725",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://go.dev/cl/709860",
						"https://go.dev/issue/75680",
						"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
						"https://pkg.go.dev/vuln/GO-2025-4006",
						"http://www.openwall.com/lists/oss-security/2025/10/08/1"
					],
					"description": "The ParseAddress function constructs domain-literal address components through repeated string concatenation. When parsing large domain-literal components, this can cause excessive CPU consumption.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-61725",
							"epss": 0.00031,
							"percentile": 0.08471,
							"date": "2026-01-16"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "libcap",
							"version": "0:2.73-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1279",
						"versionConstraint": "< 2.73-1.amzn2023.0.4 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.73-1.amzn2023.0.4"
					}
				}
			],
			"artifact": {
				"id": "7144ea2d6d07b6a6",
				"name": "libcap",
				"version": "2.73-1.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"BSD-3-Clause OR GPL-2.0-only"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:libcap:2.73-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcap:libcap:2.73-1.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/libcap@2.73-1.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=libcap-2.73-1.amzn2023.0.3.src.rpm",
				"upstreams": [],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-61723",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61723",
				"namespace": "nvd:cpe",
				"severity": "High",
				"urls": [
					"https://go.dev/cl/709858",
					"https://go.dev/issue/75676",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4009",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "The processing time for parsing some invalid inputs scales non-linearly with respect to the size of the input. This affects programs which parse untrusted PEM inputs.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
						"metrics": {
							"baseScore": 7.5,
							"exploitabilityScore": 3.9,
							"impactScore": 3.6
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-61723",
						"epss": 0.00031,
						"percentile": 0.08471,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.02325
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-61723",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-61725",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61725",
				"namespace": "nvd:cpe",
				"severity": "High",
				"urls": [
					"https://go.dev/cl/709860",
					"https://go.dev/issue/75680",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4006",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "The ParseAddress function constructs domain-literal address components through repeated string concatenation. When parsing large domain-literal components, this can cause excessive CPU consumption.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
						"metrics": {
							"baseScore": 7.5,
							"exploitabilityScore": 3.9,
							"impactScore": 3.6
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-61725",
						"epss": 0.00031,
						"percentile": 0.08471,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.02325
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-61725",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-58185",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58185",
				"namespace": "nvd:cpe",
				"severity": "Medium",
				"urls": [
					"https://go.dev/cl/709856",
					"https://go.dev/issue/75671",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4011",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "Parsing a maliciously crafted DER payload could allocate large amounts of memory, causing memory exhaustion.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
						"metrics": {
							"baseScore": 5.3,
							"exploitabilityScore": 3.9,
							"impactScore": 1.5
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-58185",
						"epss": 0.00034,
						"percentile": 0.09786,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.01751
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-58185",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-47912",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-47912",
				"namespace": "nvd:cpe",
				"severity": "Medium",
				"urls": [
					"https://go.dev/cl/709857",
					"https://go.dev/issue/75678",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4010",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "The Parse function permits values other than IPv6 addresses to be included in square brackets within the host component of a URL. RFC 3986 permits IPv6 addresses to be included within the host component, enclosed within square brackets. For example: \"http://[::1]/\". IPv4 addresses and hostnames must not appear within square brackets. Parse did not enforce this requirement.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
						"metrics": {
							"baseScore": 5.3,
							"exploitabilityScore": 3.9,
							"impactScore": 1.5
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-47912",
						"epss": 0.00033,
						"percentile": 0.0924,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.016995
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-47912",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-58186",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58186",
				"namespace": "nvd:cpe",
				"severity": "Medium",
				"urls": [
					"https://go.dev/cl/709855",
					"https://go.dev/issue/75672",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4012",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "Despite HTTP headers having a default limit of 1MB, the number of cookies that can be parsed does not have a limit. By sending a lot of very small cookies such as \"a=;\", an attacker can make an HTTP server allocate a large amount of structs, causing large memory consumption.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
						"metrics": {
							"baseScore": 5.3,
							"exploitabilityScore": 3.9,
							"impactScore": 1.5
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-58186",
						"epss": 0.0003,
						"percentile": 0.08193,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.015449999999999999
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-58186",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-61724",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61724",
				"namespace": "nvd:cpe",
				"severity": "Medium",
				"urls": [
					"https://go.dev/cl/709859",
					"https://go.dev/issue/75716",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4015",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "The Reader.ReadResponse function constructs a response string through repeated string concatenation of lines. When the number of lines in a response is large, this can cause excessive CPU consumption.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
						"metrics": {
							"baseScore": 5.3,
							"exploitabilityScore": 3.9,
							"impactScore": 1.5
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-61724",
						"epss": 0.00027,
						"percentile": 0.06886,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.013905000000000003
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-61724",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1225",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1225.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "Issue summary: An application trying to decrypt CMS messages encrypted usingpassword based encryption can trigger an out-of-bounds read and write.Impact summary: This out-of-bounds read may trigger a crash which leads toDenial of Service for an application. The out-of-bounds write can causea memory corruption which can have various consequences includinga Denial of Service or Execution of attacker-supplied code.Although the consequences of a successful exploit of this vulnerabilitycould be severe, the probability that the attacker would be able toperform it is low. Besides, password based (PWRI) encryption support in CMSmessages is very rarely used. For that reason the issue was assessed asModerate severity according to our Security Policy.The FIPS modules in 3.5, 3.4, 3.3, 3.2, 3.1 and 3.0 are not affected by thisissue, as the CMS implementation is outside the OpenSSL FIPS moduleboundary. (CVE-2025-9230)Issue summary: A timing side-channel which could potentially allow remoterecovery of the private key exists in the SM2 algorithm implementation on 64 bitARM platforms.Impact summary: A timing side-channel in SM2 signature computations on 64 bitARM platforms could allow recovering the private key by an attacker..While remote key recovery over a network was not attempted by the reporter,timing measurements revealed a timing signal which may allow such an attack.OpenSSL does not directly support certificates with SM2 keys in TLS, and sothis CVE is not relevant in most TLS contexts.  However, given that it ispossible to add support for such certificates via a custom provider, coupledwith the fact that in such a custom provider context the private key may berecoverable via remote timing measurements, we consider this to be a Moderateseverity issue.The FIPS modules in 3.5, 3.4, 3.3, 3.2, 3.1 and 3.0 are not affected by thisissue, as SM2 is not an approved algorithm. (CVE-2025-9231)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-9230",
						"epss": 0.00026,
						"percentile": 0.06697,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-9231",
						"epss": 0.00016,
						"percentile": 0.02811,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-9230",
						"cwe": "CWE-125",
						"source": "openssl-security@openssl.org",
						"type": "Secondary"
					},
					{
						"cve": "CVE-2025-9230",
						"cwe": "CWE-787",
						"source": "openssl-security@openssl.org",
						"type": "Secondary"
					},
					{
						"cve": "CVE-2025-9231",
						"cwe": "CWE-385",
						"source": "openssl-security@openssl.org",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"3.2.2-1.amzn2023.0.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "3.2.2-1.amzn2023.0.2",
							"date": "2025-10-14",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.013
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-9230",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-9230",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://github.com/openssl/openssl/commit/5965ea5dd6960f36d8b7f74f8eac67a8eb8f2b45",
						"https://github.com/openssl/openssl/commit/9e91358f365dee6c446dcdcdb01c04d2743fd280",
						"https://github.com/openssl/openssl/commit/a79c4ce559c6a3a8fd4109e9f33c1185d5bf2def",
						"https://github.com/openssl/openssl/commit/b5282d677551afda7d20e9c00e09561b547b2dfd",
						"https://github.com/openssl/openssl/commit/bae259a211ada6315dc50900686daaaaaa55f482",
						"https://github.openssl.org/openssl/extended-releases/commit/c2b96348bfa662f25f4fabf81958ae822063dae3",
						"https://github.openssl.org/openssl/extended-releases/commit/dfbaf161d8dafc1132dd88cd48ad990ed9b4c8ba",
						"https://openssl-library.org/news/secadv/20250930.txt",
						"http://www.openwall.com/lists/oss-security/2025/09/30/5",
						"https://lists.debian.org/debian-lts-announce/2025/10/msg00001.html"
					],
					"description": "Issue summary: An application trying to decrypt CMS messages encrypted using\npassword based encryption can trigger an out-of-bounds read and write.\n\nImpact summary: This out-of-bounds read may trigger a crash which leads to\nDenial of Service for an application. The out-of-bounds write can cause\na memory corruption which can have various consequences including\na Denial of Service or Execution of attacker-supplied code.\n\nAlthough the consequences of a successful exploit of this vulnerability\ncould be severe, the probability that the attacker would be able to\nperform it is low. Besides, password based (PWRI) encryption support in CMS\nmessages is very rarely used. For that reason the issue was assessed as\nModerate severity according to our Security Policy.\n\nThe FIPS modules in 3.5, 3.4, 3.3, 3.2, 3.1 and 3.0 are not affected by this\nissue, as the CMS implementation is outside the OpenSSL FIPS module\nboundary.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-9230",
							"epss": 0.00026,
							"percentile": 0.06697,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-9230",
							"cwe": "CWE-125",
							"source": "openssl-security@openssl.org",
							"type": "Secondary"
						},
						{
							"cve": "CVE-2025-9230",
							"cwe": "CWE-787",
							"source": "openssl-security@openssl.org",
							"type": "Secondary"
						}
					]
				},
				{
					"id": "CVE-2025-9231",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-9231",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/openssl/openssl/commit/567f64386e43683888212226824b6a179885a0fe",
						"https://github.com/openssl/openssl/commit/cba616c26ac8e7b37de5e77762e505ba5ca51698",
						"https://github.com/openssl/openssl/commit/eed5adc9f969d77c94f213767acbb41ff923b6f4",
						"https://github.com/openssl/openssl/commit/fc47a2ec078912b3e914fab5734535e76c4820c2",
						"https://openssl-library.org/news/secadv/20250930.txt",
						"http://www.openwall.com/lists/oss-security/2025/09/30/5"
					],
					"description": "Issue summary: A timing side-channel which could potentially allow remote\nrecovery of the private key exists in the SM2 algorithm implementation on 64 bit\nARM platforms.\n\nImpact summary: A timing side-channel in SM2 signature computations on 64 bit\nARM platforms could allow recovering the private key by an attacker..\n\nWhile remote key recovery over a network was not attempted by the reporter,\ntiming measurements revealed a timing signal which may allow such an attack.\n\nOpenSSL does not directly support certificates with SM2 keys in TLS, and so\nthis CVE is not relevant in most TLS contexts.  However, given that it is\npossible to add support for such certificates via a custom provider, coupled\nwith the fact that in such a custom provider context the private key may be\nrecoverable via remote timing measurements, we consider this to be a Moderate\nseverity issue.\n\nThe FIPS modules in 3.5, 3.4, 3.3, 3.2, 3.1 and 3.0 are not affected by this\nissue, as SM2 is not an approved algorithm.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L",
							"metrics": {
								"baseScore": 6.5,
								"exploitabilityScore": 3.9,
								"impactScore": 2.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-9231",
							"epss": 0.00016,
							"percentile": 0.02811,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-9231",
							"cwe": "CWE-385",
							"source": "openssl-security@openssl.org",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "openssl-fips-provider-latest",
							"version": "1:3.2.2-1.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1225",
						"versionConstraint": "< 3.2.2-1.amzn2023.0.2 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.2.2-1.amzn2023.0.2"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "openssl",
							"version": "3.2.2-1.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1225",
						"versionConstraint": "< 3.2.2-1.amzn2023.0.2 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.2.2-1.amzn2023.0.2"
					}
				}
			],
			"artifact": {
				"id": "0fc5a98a86036f65",
				"name": "openssl-fips-provider-latest",
				"version": "1:3.2.2-1.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"ASL 2.0"
				],
				"cpes": [
					"cpe:2.3:a:openssl-fips-provider-latest:openssl-fips-provider-latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl-fips-provider-latest:openssl_fips_provider_latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl_fips_provider_latest:openssl-fips-provider-latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl_fips_provider_latest:openssl_fips_provider_latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl-fips-provider:openssl-fips-provider-latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl-fips-provider:openssl_fips_provider_latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl_fips_provider:openssl-fips-provider-latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl_fips_provider:openssl_fips_provider_latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl-fips:openssl-fips-provider-latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl-fips:openssl_fips_provider_latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl_fips:openssl-fips-provider-latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl_fips:openssl_fips_provider_latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:openssl-fips-provider-latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:openssl_fips_provider_latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl:openssl-fips-provider-latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl:openssl_fips_provider_latest:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/openssl-fips-provider-latest@3.2.2-1.amzn2023.0.1?arch=aarch64&distro=amzn-2023&epoch=1&upstream=openssl-3.2.2-1.amzn2023.0.1.src.rpm",
				"upstreams": [
					{
						"name": "openssl",
						"version": "3.2.2-1.amzn2023.0.1"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": 1,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1225",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1225.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "Issue summary: An application trying to decrypt CMS messages encrypted usingpassword based encryption can trigger an out-of-bounds read and write.Impact summary: This out-of-bounds read may trigger a crash which leads toDenial of Service for an application. The out-of-bounds write can causea memory corruption which can have various consequences includinga Denial of Service or Execution of attacker-supplied code.Although the consequences of a successful exploit of this vulnerabilitycould be severe, the probability that the attacker would be able toperform it is low. Besides, password based (PWRI) encryption support in CMSmessages is very rarely used. For that reason the issue was assessed asModerate severity according to our Security Policy.The FIPS modules in 3.5, 3.4, 3.3, 3.2, 3.1 and 3.0 are not affected by thisissue, as the CMS implementation is outside the OpenSSL FIPS moduleboundary. (CVE-2025-9230)Issue summary: A timing side-channel which could potentially allow remoterecovery of the private key exists in the SM2 algorithm implementation on 64 bitARM platforms.Impact summary: A timing side-channel in SM2 signature computations on 64 bitARM platforms could allow recovering the private key by an attacker..While remote key recovery over a network was not attempted by the reporter,timing measurements revealed a timing signal which may allow such an attack.OpenSSL does not directly support certificates with SM2 keys in TLS, and sothis CVE is not relevant in most TLS contexts.  However, given that it ispossible to add support for such certificates via a custom provider, coupledwith the fact that in such a custom provider context the private key may berecoverable via remote timing measurements, we consider this to be a Moderateseverity issue.The FIPS modules in 3.5, 3.4, 3.3, 3.2, 3.1 and 3.0 are not affected by thisissue, as SM2 is not an approved algorithm. (CVE-2025-9231)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-9230",
						"epss": 0.00026,
						"percentile": 0.06697,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-9231",
						"epss": 0.00016,
						"percentile": 0.02811,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-9230",
						"cwe": "CWE-125",
						"source": "openssl-security@openssl.org",
						"type": "Secondary"
					},
					{
						"cve": "CVE-2025-9230",
						"cwe": "CWE-787",
						"source": "openssl-security@openssl.org",
						"type": "Secondary"
					},
					{
						"cve": "CVE-2025-9231",
						"cwe": "CWE-385",
						"source": "openssl-security@openssl.org",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"3.2.2-1.amzn2023.0.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "3.2.2-1.amzn2023.0.2",
							"date": "2025-10-14",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.013
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-9230",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-9230",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://github.com/openssl/openssl/commit/5965ea5dd6960f36d8b7f74f8eac67a8eb8f2b45",
						"https://github.com/openssl/openssl/commit/9e91358f365dee6c446dcdcdb01c04d2743fd280",
						"https://github.com/openssl/openssl/commit/a79c4ce559c6a3a8fd4109e9f33c1185d5bf2def",
						"https://github.com/openssl/openssl/commit/b5282d677551afda7d20e9c00e09561b547b2dfd",
						"https://github.com/openssl/openssl/commit/bae259a211ada6315dc50900686daaaaaa55f482",
						"https://github.openssl.org/openssl/extended-releases/commit/c2b96348bfa662f25f4fabf81958ae822063dae3",
						"https://github.openssl.org/openssl/extended-releases/commit/dfbaf161d8dafc1132dd88cd48ad990ed9b4c8ba",
						"https://openssl-library.org/news/secadv/20250930.txt",
						"http://www.openwall.com/lists/oss-security/2025/09/30/5",
						"https://lists.debian.org/debian-lts-announce/2025/10/msg00001.html"
					],
					"description": "Issue summary: An application trying to decrypt CMS messages encrypted using\npassword based encryption can trigger an out-of-bounds read and write.\n\nImpact summary: This out-of-bounds read may trigger a crash which leads to\nDenial of Service for an application. The out-of-bounds write can cause\na memory corruption which can have various consequences including\na Denial of Service or Execution of attacker-supplied code.\n\nAlthough the consequences of a successful exploit of this vulnerability\ncould be severe, the probability that the attacker would be able to\nperform it is low. Besides, password based (PWRI) encryption support in CMS\nmessages is very rarely used. For that reason the issue was assessed as\nModerate severity according to our Security Policy.\n\nThe FIPS modules in 3.5, 3.4, 3.3, 3.2, 3.1 and 3.0 are not affected by this\nissue, as the CMS implementation is outside the OpenSSL FIPS module\nboundary.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-9230",
							"epss": 0.00026,
							"percentile": 0.06697,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-9230",
							"cwe": "CWE-125",
							"source": "openssl-security@openssl.org",
							"type": "Secondary"
						},
						{
							"cve": "CVE-2025-9230",
							"cwe": "CWE-787",
							"source": "openssl-security@openssl.org",
							"type": "Secondary"
						}
					]
				},
				{
					"id": "CVE-2025-9231",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-9231",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/openssl/openssl/commit/567f64386e43683888212226824b6a179885a0fe",
						"https://github.com/openssl/openssl/commit/cba616c26ac8e7b37de5e77762e505ba5ca51698",
						"https://github.com/openssl/openssl/commit/eed5adc9f969d77c94f213767acbb41ff923b6f4",
						"https://github.com/openssl/openssl/commit/fc47a2ec078912b3e914fab5734535e76c4820c2",
						"https://openssl-library.org/news/secadv/20250930.txt",
						"http://www.openwall.com/lists/oss-security/2025/09/30/5"
					],
					"description": "Issue summary: A timing side-channel which could potentially allow remote\nrecovery of the private key exists in the SM2 algorithm implementation on 64 bit\nARM platforms.\n\nImpact summary: A timing side-channel in SM2 signature computations on 64 bit\nARM platforms could allow recovering the private key by an attacker..\n\nWhile remote key recovery over a network was not attempted by the reporter,\ntiming measurements revealed a timing signal which may allow such an attack.\n\nOpenSSL does not directly support certificates with SM2 keys in TLS, and so\nthis CVE is not relevant in most TLS contexts.  However, given that it is\npossible to add support for such certificates via a custom provider, coupled\nwith the fact that in such a custom provider context the private key may be\nrecoverable via remote timing measurements, we consider this to be a Moderate\nseverity issue.\n\nThe FIPS modules in 3.5, 3.4, 3.3, 3.2, 3.1 and 3.0 are not affected by this\nissue, as SM2 is not an approved algorithm.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L",
							"metrics": {
								"baseScore": 6.5,
								"exploitabilityScore": 3.9,
								"impactScore": 2.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-9231",
							"epss": 0.00016,
							"percentile": 0.02811,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-9231",
							"cwe": "CWE-385",
							"source": "openssl-security@openssl.org",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "openssl-libs",
							"version": "1:3.2.2-1.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1225",
						"versionConstraint": "< 3.2.2-1.amzn2023.0.2 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.2.2-1.amzn2023.0.2"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "openssl",
							"version": "3.2.2-1.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1225",
						"versionConstraint": "< 3.2.2-1.amzn2023.0.2 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.2.2-1.amzn2023.0.2"
					}
				}
			],
			"artifact": {
				"id": "c3120755241e9b25",
				"name": "openssl-libs",
				"version": "1:3.2.2-1.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"ASL 2.0"
				],
				"cpes": [
					"cpe:2.3:a:openssl-libs:openssl-libs:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl-libs:openssl_libs:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl_libs:openssl-libs:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl_libs:openssl_libs:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:openssl-libs:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:openssl_libs:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl:openssl-libs:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:openssl:openssl_libs:1\\:3.2.2-1.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/openssl-libs@3.2.2-1.amzn2023.0.1?arch=aarch64&distro=amzn-2023&epoch=1&upstream=openssl-3.2.2-1.amzn2023.0.1.src.rpm",
				"upstreams": [
					{
						"name": "openssl",
						"version": "3.2.2-1.amzn2023.0.1"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": 1,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1311",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1311.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "High",
				"urls": [],
				"description": "A heap-based buffer overflow problem was found in glib through an incorrect calculation of buffer size in the g_escape_uri_string() function. If the string to escape contains a very large number of unacceptable characters (which would need escaping), the calculation of the length of the escaped string could overflow, leading to a potential write off the end of the newly allocated string. (CVE-2025-13601)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-13601",
						"epss": 0.00017,
						"percentile": 0.03082,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-13601",
						"cwe": "CWE-190",
						"source": "secalert@redhat.com",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"2.82.2-767.amzn2023"
					],
					"state": "fixed",
					"available": [
						{
							"version": "2.82.2-767.amzn2023",
							"date": "2025-12-08",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.012750000000000001
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-13601",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-13601",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://access.redhat.com/security/cve/CVE-2025-13601",
						"https://bugzilla.redhat.com/show_bug.cgi?id=2416741",
						"https://gitlab.gnome.org/GNOME/glib/-/issues/3827",
						"https://gitlab.gnome.org/GNOME/glib/-/merge_requests/4914"
					],
					"description": "A heap-based buffer overflow problem was found in glib through an incorrect calculation of buffer size in the g_escape_uri_string() function. If the string to escape contains a very large number of unacceptable characters (which would need escaping), the calculation of the length of the escaped string could overflow, leading to a potential write off the end of the newly allocated string.",
					"cvss": [
						{
							"source": "secalert@redhat.com",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H",
							"metrics": {
								"baseScore": 7.7,
								"exploitabilityScore": 2.6,
								"impactScore": 5.2
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-13601",
							"epss": 0.00017,
							"percentile": 0.03082,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-13601",
							"cwe": "CWE-190",
							"source": "secalert@redhat.com",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "glib2",
							"version": "0:2.82.2-766.amzn2023"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1311",
						"versionConstraint": "< 2.82.2-767.amzn2023 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.82.2-767.amzn2023"
					}
				}
			],
			"artifact": {
				"id": "05c920c8db1ab96f",
				"name": "glib2",
				"version": "2.82.2-766.amzn2023",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"LGPL-2.1-or-later"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:glib2:2.82.2-766.amzn2023:*:*:*:*:*:*:*",
					"cpe:2.3:a:glib2:glib2:2.82.2-766.amzn2023:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/glib2@2.82.2-766.amzn2023?arch=aarch64&distro=amzn-2023&upstream=glib2-2.82.2-766.amzn2023.src.rpm",
				"upstreams": [],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-58187",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58187",
				"namespace": "nvd:cpe",
				"severity": "High",
				"urls": [
					"https://go.dev/cl/709854",
					"https://go.dev/issue/75681",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4007",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "Due to the design of the name constraint checking algorithm, the processing time of some inputs scale non-linearly with respect to the size of the certificate. This affects programs which validate arbitrary certificate chains.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
						"metrics": {
							"baseScore": 7.5,
							"exploitabilityScore": 3.9,
							"impactScore": 3.6
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-58187",
						"epss": 0.00016,
						"percentile": 0.02809,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.9",
						"1.25.3"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.9",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.3",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.012000000000000002
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-58187",
						"versionConstraint": "< 1.24.9,>= 1.25.0, < 1.25.3 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.9"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-58188",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58188",
				"namespace": "nvd:cpe",
				"severity": "High",
				"urls": [
					"https://go.dev/cl/709853",
					"https://go.dev/issue/75675",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4013",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "Validating certificate chains which contain DSA public keys can cause programs to panic, due to a interface cast that assumes they implement the Equal method. This affects programs which validate arbitrary certificate chains.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
						"metrics": {
							"baseScore": 7.5,
							"exploitabilityScore": 3.9,
							"impactScore": 3.6
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-58188",
						"epss": 0.00016,
						"percentile": 0.02809,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.012000000000000002
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-58188",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-61729",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61729",
				"namespace": "nvd:cpe",
				"severity": "High",
				"urls": [
					"https://go.dev/cl/725920",
					"https://go.dev/issue/76445",
					"https://groups.google.com/g/golang-announce/c/8FJoBkPddm4",
					"https://pkg.go.dev/vuln/GO-2025-4155"
				],
				"description": "Within HostnameError.Error(), when constructing an error string, there is no limit to the number of hosts that will be printed out. Furthermore, the error string is constructed by repeated string concatenation, leading to quadratic runtime. Therefore, a certificate provided by a malicious actor can result in excessive resource consumption.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
						"metrics": {
							"baseScore": 7.5,
							"exploitabilityScore": 3.9,
							"impactScore": 3.6
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-61729",
						"epss": 0.00015,
						"percentile": 0.02311,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-61729",
						"cwe": "CWE-295",
						"source": "nvd@nist.gov",
						"type": "Primary"
					}
				],
				"fix": {
					"versions": [
						"1.24.11",
						"1.25.5"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.11",
							"date": "2025-12-04",
							"kind": "first-observed"
						},
						{
							"version": "1.25.5",
							"date": "2025-12-04",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.01125
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-61729",
						"versionConstraint": "< 1.24.11,>= 1.25.0, < 1.25.5 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.11"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-58189",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58189",
				"namespace": "nvd:cpe",
				"severity": "Medium",
				"urls": [
					"https://go.dev/cl/707776",
					"https://go.dev/issue/75652",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4008",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "When Conn.Handshake fails during ALPN negotiation the error contains attacker controlled information (the ALPN protocols sent by the client) which is not escaped.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
						"metrics": {
							"baseScore": 5.3,
							"exploitabilityScore": 3.9,
							"impactScore": 1.5
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-58189",
						"epss": 0.0002,
						"percentile": 0.04414,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.0103
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-58189",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1216",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1216.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "When extracting a tar archive pip may not check symbolic links point into the extraction directory if the tarfile module doesn't implement PEP 706.Note that upgrading pip to a \"fixed\" version for this vulnerability doesn't fix all known vulnerabilities that are remediated by using a Python version that implements PEP 706.Note that this is a vulnerability in pip's fallback implementation of tar extraction for Python versions that don't implement PEP 706and therefore are not secure to all vulnerabilities in the Python 'tarfile' module. If you're using a Python version that implements PEP 706then pip doesn't use the \"vulnerable\" fallback code.Mitigations include upgrading to a version of pip that includes the fix, upgrading to a Python version that implements PEP 706 (Python >=3.9.17, >=3.10.12, >=3.11.4, or >=3.12),applying the linked patch, or inspecting source distributions (sdists) before installation as is already a best-practice. (CVE-2025-8869)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-8869",
						"epss": 0.0002,
						"percentile": 0.04575,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"21.3.1-2.amzn2023.0.14"
					],
					"state": "fixed",
					"available": [
						{
							"version": "21.3.1-2.amzn2023.0.14",
							"date": "2025-10-14",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.01
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-8869",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-8869",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://github.com/pypa/pip/pull/13550",
						"https://mail.python.org/archives/list/security-announce@python.org/thread/IF5A3GCJY3VH7BVHJKOWOJFKTW7VFQEN/",
						"https://lists.debian.org/debian-lts-announce/2025/10/msg00028.html"
					],
					"description": "When extracting a tar archive pip may not check symbolic links point into the extraction directory if the tarfile module doesn't implement PEP 706.\nNote that upgrading pip to a \"fixed\" version for this vulnerability doesn't fix all known vulnerabilities that are remediated by using a Python version that implements PEP 706.\n\nNote that this is a vulnerability in pip's fallback implementation of tar extraction for Python versions that don't implement PEP 706\nand therefore are not secure to all vulnerabilities in the Python 'tarfile' module. If you're using a Python version that implements PEP 706\nthen pip doesn't use the \"vulnerable\" fallback code.\n\nMitigations include upgrading to a version of pip that includes the fix, upgrading to a Python version that implements PEP 706 (Python >=3.9.17, >=3.10.12, >=3.11.4, or >=3.12),\napplying the linked patch, or inspecting source distributions (sdists) before installation as is already a best-practice.",
					"cvss": [
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 5.9
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-8869",
							"epss": 0.0002,
							"percentile": 0.04575,
							"date": "2026-01-16"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3-pip-wheel",
							"version": "0:21.3.1-2.amzn2023.0.13"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1216",
						"versionConstraint": "< 21.3.1-2.amzn2023.0.14 (rpm)"
					},
					"fix": {
						"suggestedVersion": "21.3.1-2.amzn2023.0.14"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python-pip",
							"version": "21.3.1-2.amzn2023.0.13"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1216",
						"versionConstraint": "< 21.3.1-2.amzn2023.0.14 (rpm)"
					},
					"fix": {
						"suggestedVersion": "21.3.1-2.amzn2023.0.14"
					}
				}
			],
			"artifact": {
				"id": "a8fa56bd905e2027",
				"name": "python3-pip-wheel",
				"version": "21.3.1-2.amzn2023.0.13",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"MIT and Python and ASL 2.0 and BSD and ISC and LGPLv2 and MPLv2.0 and (ASL 2.0 or BSD)"
				],
				"cpes": [
					"cpe:2.3:a:python3-pip-wheel:python3-pip-wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3-pip-wheel:python3_pip_wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_pip_wheel:python3-pip-wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_pip_wheel:python3_pip_wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:python3-pip-wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:python3_pip_wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3-pip:python3-pip-wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3-pip:python3_pip_wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_pip:python3-pip-wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_pip:python3_pip_wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3-pip-wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3_pip_wheel:21.3.1-2.amzn2023.0.13:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/python3-pip-wheel@21.3.1-2.amzn2023.0.13?arch=noarch&distro=amzn-2023&upstream=python-pip-21.3.1-2.amzn2023.0.13.src.rpm",
				"upstreams": [
					{
						"name": "python-pip",
						"version": "21.3.1-2.amzn2023.0.13"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1179",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1179.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "The regcomp function in the GNU C library version from 2.4 to 2.41 is subject to a double free if some previous allocation fails. It can be accomplished either by a malloc failure or by using an interposed malloc that injects random malloc failures. The double free can allow buffer manipulation depending of how the regex is constructed. This issue affects all architectures and ABIs supported by the GNU C library. (CVE-2025-8058)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-8058",
						"epss": 0.0002,
						"percentile": 0.04343,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-8058",
						"cwe": "CWE-415",
						"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"2.34-231.amzn2023.0.1"
					],
					"state": "fixed",
					"available": [
						{
							"version": "2.34-231.amzn2023.0.1",
							"date": "2025-09-15",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.01
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-8058",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-8058",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://sourceware.org/bugzilla/show_bug.cgi?id=33185",
						"https://sourceware.org/git/?p=glibc.git;a=commit;h=3ff17af18c38727b88d9115e536c069e6b5d601f",
						"http://www.openwall.com/lists/oss-security/2025/07/23/1"
					],
					"description": "The regcomp function in the GNU C library version from 2.4 to 2.41 is \nsubject to a double free if some previous allocation fails. It can be \naccomplished either by a malloc failure or by using an interposed malloc\n that injects random malloc failures. The double free can allow buffer \nmanipulation depending of how the regex is constructed. This issue \naffects all architectures and ABIs supported by the GNU C library.",
					"cvss": [
						{
							"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:P/VC:L/VI:L/VA:H/SC:L/SI:L/SA:H/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 5.9
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-8058",
							"epss": 0.0002,
							"percentile": 0.04343,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-8058",
							"cwe": "CWE-415",
							"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "glibc",
							"version": "0:2.34-196.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1179",
						"versionConstraint": "< 2.34-231.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.34-231.amzn2023.0.1"
					}
				}
			],
			"artifact": {
				"id": "ab35851511257589",
				"name": "glibc",
				"version": "2.34-196.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"LGPLv2+ and LGPLv2+ with exceptions and GPLv2+ and GPLv2+ with exceptions and BSD and Inner-Net and ISC and Public Domain and GFDL"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:glibc:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc:glibc:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/glibc@2.34-196.amzn2023.0.1?arch=aarch64&distro=amzn-2023&upstream=glibc-2.34-196.amzn2023.0.1.src.rpm",
				"upstreams": [],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1179",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1179.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "The regcomp function in the GNU C library version from 2.4 to 2.41 is subject to a double free if some previous allocation fails. It can be accomplished either by a malloc failure or by using an interposed malloc that injects random malloc failures. The double free can allow buffer manipulation depending of how the regex is constructed. This issue affects all architectures and ABIs supported by the GNU C library. (CVE-2025-8058)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-8058",
						"epss": 0.0002,
						"percentile": 0.04343,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-8058",
						"cwe": "CWE-415",
						"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"2.34-231.amzn2023.0.1"
					],
					"state": "fixed",
					"available": [
						{
							"version": "2.34-231.amzn2023.0.1",
							"date": "2025-09-15",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.01
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-8058",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-8058",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://sourceware.org/bugzilla/show_bug.cgi?id=33185",
						"https://sourceware.org/git/?p=glibc.git;a=commit;h=3ff17af18c38727b88d9115e536c069e6b5d601f",
						"http://www.openwall.com/lists/oss-security/2025/07/23/1"
					],
					"description": "The regcomp function in the GNU C library version from 2.4 to 2.41 is \nsubject to a double free if some previous allocation fails. It can be \naccomplished either by a malloc failure or by using an interposed malloc\n that injects random malloc failures. The double free can allow buffer \nmanipulation depending of how the regex is constructed. This issue \naffects all architectures and ABIs supported by the GNU C library.",
					"cvss": [
						{
							"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:P/VC:L/VI:L/VA:H/SC:L/SI:L/SA:H/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 5.9
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-8058",
							"epss": 0.0002,
							"percentile": 0.04343,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-8058",
							"cwe": "CWE-415",
							"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "glibc-common",
							"version": "0:2.34-196.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1179",
						"versionConstraint": "< 2.34-231.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.34-231.amzn2023.0.1"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "glibc",
							"version": "2.34-196.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1179",
						"versionConstraint": "< 2.34-231.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.34-231.amzn2023.0.1"
					}
				}
			],
			"artifact": {
				"id": "f369dd175f1cb313",
				"name": "glibc-common",
				"version": "2.34-196.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"LGPLv2+ and LGPLv2+ with exceptions and GPLv2+ and GPLv2+ with exceptions and BSD and Inner-Net and ISC and Public Domain and GFDL"
				],
				"cpes": [
					"cpe:2.3:a:glibc-common:glibc-common:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc-common:glibc_common:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc_common:glibc-common:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc_common:glibc_common:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:glibc-common:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:glibc_common:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc:glibc-common:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc:glibc_common:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/glibc-common@2.34-196.amzn2023.0.1?arch=aarch64&distro=amzn-2023&upstream=glibc-2.34-196.amzn2023.0.1.src.rpm",
				"upstreams": [
					{
						"name": "glibc",
						"version": "2.34-196.amzn2023.0.1"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1179",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1179.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "The regcomp function in the GNU C library version from 2.4 to 2.41 is subject to a double free if some previous allocation fails. It can be accomplished either by a malloc failure or by using an interposed malloc that injects random malloc failures. The double free can allow buffer manipulation depending of how the regex is constructed. This issue affects all architectures and ABIs supported by the GNU C library. (CVE-2025-8058)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-8058",
						"epss": 0.0002,
						"percentile": 0.04343,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-8058",
						"cwe": "CWE-415",
						"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"2.34-231.amzn2023.0.1"
					],
					"state": "fixed",
					"available": [
						{
							"version": "2.34-231.amzn2023.0.1",
							"date": "2025-09-15",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.01
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-8058",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-8058",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://sourceware.org/bugzilla/show_bug.cgi?id=33185",
						"https://sourceware.org/git/?p=glibc.git;a=commit;h=3ff17af18c38727b88d9115e536c069e6b5d601f",
						"http://www.openwall.com/lists/oss-security/2025/07/23/1"
					],
					"description": "The regcomp function in the GNU C library version from 2.4 to 2.41 is \nsubject to a double free if some previous allocation fails. It can be \naccomplished either by a malloc failure or by using an interposed malloc\n that injects random malloc failures. The double free can allow buffer \nmanipulation depending of how the regex is constructed. This issue \naffects all architectures and ABIs supported by the GNU C library.",
					"cvss": [
						{
							"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:P/VC:L/VI:L/VA:H/SC:L/SI:L/SA:H/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 5.9
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-8058",
							"epss": 0.0002,
							"percentile": 0.04343,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-8058",
							"cwe": "CWE-415",
							"source": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "glibc-minimal-langpack",
							"version": "0:2.34-196.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1179",
						"versionConstraint": "< 2.34-231.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.34-231.amzn2023.0.1"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "glibc",
							"version": "2.34-196.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1179",
						"versionConstraint": "< 2.34-231.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.34-231.amzn2023.0.1"
					}
				}
			],
			"artifact": {
				"id": "6de9e1df6cda0343",
				"name": "glibc-minimal-langpack",
				"version": "2.34-196.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"LGPLv2+ and LGPLv2+ with exceptions and GPLv2+ and GPLv2+ with exceptions and BSD and Inner-Net and ISC and Public Domain and GFDL"
				],
				"cpes": [
					"cpe:2.3:a:glibc-minimal-langpack:glibc-minimal-langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc-minimal-langpack:glibc_minimal_langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc_minimal_langpack:glibc-minimal-langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc_minimal_langpack:glibc_minimal_langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc-minimal:glibc-minimal-langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc-minimal:glibc_minimal_langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc_minimal:glibc-minimal-langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc_minimal:glibc_minimal_langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:glibc-minimal-langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:glibc_minimal_langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc:glibc-minimal-langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:glibc:glibc_minimal_langpack:2.34-196.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/glibc-minimal-langpack@2.34-196.amzn2023.0.1?arch=aarch64&distro=amzn-2023&upstream=glibc-2.34-196.amzn2023.0.1.src.rpm",
				"upstreams": [
					{
						"name": "glibc",
						"version": "2.34-196.amzn2023.0.1"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1194",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1194.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "A flaw was found in GNU Coreutils. The sort utility's begfield() function is vulnerable to a heap buffer under-read. The program may access memory outside the allocated buffer if a user runs a crafted command using the traditional key format. A malicious input could lead to a crash or leak sensitive data. (CVE-2025-5278)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-5278",
						"epss": 0.00018,
						"percentile": 0.03849,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-5278",
						"cwe": "CWE-121",
						"source": "secalert@redhat.com",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"8.32-30.amzn2023.0.4"
					],
					"state": "fixed",
					"available": [
						{
							"version": "8.32-30.amzn2023.0.4",
							"date": "2025-09-29",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.009000000000000001
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-5278",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-5278",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://access.redhat.com/security/cve/CVE-2025-5278",
						"https://bugzilla.redhat.com/show_bug.cgi?id=2368764",
						"https://cgit.git.savannah.gnu.org/cgit/coreutils.git/commit/?id=8c9602e3a145e9596dc1a63c6ed67865814b6633",
						"http://www.openwall.com/lists/oss-security/2025/05/27/2",
						"http://www.openwall.com/lists/oss-security/2025/05/29/1",
						"http://www.openwall.com/lists/oss-security/2025/05/29/2",
						"https://cgit.git.savannah.gnu.org/cgit/coreutils.git/tree/NEWS?id=8c9602e3a145e9596dc1a63c6ed67865814b6633#n14",
						"https://security-tracker.debian.org/tracker/CVE-2025-5278"
					],
					"description": "A flaw was found in GNU Coreutils. The sort utility's begfield() function is vulnerable to a heap buffer under-read. The program may access memory outside the allocated buffer if a user runs a crafted command using the traditional key format. A malicious input could lead to a crash or leak sensitive data.",
					"cvss": [
						{
							"source": "secalert@redhat.com",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:L",
							"metrics": {
								"baseScore": 4.4,
								"exploitabilityScore": 1.9,
								"impactScore": 2.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-5278",
							"epss": 0.00018,
							"percentile": 0.03849,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-5278",
							"cwe": "CWE-121",
							"source": "secalert@redhat.com",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "coreutils-single",
							"version": "0:8.32-30.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1194",
						"versionConstraint": "< 8.32-30.amzn2023.0.4 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.32-30.amzn2023.0.4"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "coreutils",
							"version": "8.32-30.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1194",
						"versionConstraint": "< 8.32-30.amzn2023.0.4 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.32-30.amzn2023.0.4"
					}
				}
			],
			"artifact": {
				"id": "87466909a827814d",
				"name": "coreutils-single",
				"version": "8.32-30.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"GPLv3+"
				],
				"cpes": [
					"cpe:2.3:a:coreutils-single:coreutils-single:8.32-30.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:coreutils-single:coreutils_single:8.32-30.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:coreutils_single:coreutils-single:8.32-30.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:coreutils_single:coreutils_single:8.32-30.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:coreutils-single:8.32-30.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:coreutils_single:8.32-30.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:coreutils:coreutils-single:8.32-30.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:coreutils:coreutils_single:8.32-30.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/coreutils-single@8.32-30.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=coreutils-8.32-30.amzn2023.0.3.src.rpm",
				"upstreams": [
					{
						"name": "coreutils",
						"version": "8.32-30.amzn2023.0.3"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-58183",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-58183",
				"namespace": "nvd:cpe",
				"severity": "Medium",
				"urls": [
					"https://go.dev/cl/709861",
					"https://go.dev/issue/75677",
					"https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI",
					"https://pkg.go.dev/vuln/GO-2025-4014",
					"http://www.openwall.com/lists/oss-security/2025/10/08/1"
				],
				"description": "tar.Reader does not set a maximum size on the number of sparse region data blocks in GNU tar pax 1.0 sparse files. A maliciously-crafted archive containing a large number of sparse regions can cause a Reader to read an unbounded amount of data from the archive into memory. When reading from a compressed source, a small compressed input can result in large allocations.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L",
						"metrics": {
							"baseScore": 4.3,
							"exploitabilityScore": 2.9,
							"impactScore": 1.5
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-58183",
						"epss": 0.00016,
						"percentile": 0.02599,
						"date": "2026-01-16"
					}
				],
				"fix": {
					"versions": [
						"1.24.8",
						"1.25.2"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.8",
							"date": "2025-11-01",
							"kind": "first-observed"
						},
						{
							"version": "1.25.2",
							"date": "2025-11-01",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.00744
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-58183",
						"versionConstraint": "< 1.24.8,>= 1.25.0, < 1.25.2 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.8"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "CVE-2025-61727",
				"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61727",
				"namespace": "nvd:cpe",
				"severity": "Medium",
				"urls": [
					"https://go.dev/cl/723900",
					"https://go.dev/issue/76442",
					"https://groups.google.com/g/golang-announce/c/8FJoBkPddm4",
					"https://pkg.go.dev/vuln/GO-2025-4175"
				],
				"description": "An excluded subdomain constraint in a certificate chain does not restrict the usage of wildcard SANs in the leaf certificate. For example a constraint that excludes the subdomain test.example.com does not prevent a leaf certificate from claiming the SAN *.example.com.",
				"cvss": [
					{
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary",
						"version": "3.1",
						"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
						"metrics": {
							"baseScore": 6.5,
							"exploitabilityScore": 3.9,
							"impactScore": 2.6
						},
						"vendorMetadata": {}
					}
				],
				"epss": [
					{
						"cve": "CVE-2025-61727",
						"epss": 0.0001,
						"percentile": 0.0085,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-61727",
						"cwe": "CWE-295",
						"source": "nvd@nist.gov",
						"type": "Primary"
					}
				],
				"fix": {
					"versions": [
						"1.24.11",
						"1.25.5"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.24.11",
							"date": "2025-12-06",
							"kind": "first-observed"
						},
						{
							"version": "1.25.5",
							"date": "2025-12-06",
							"kind": "first-observed"
						}
					]
				},
				"advisories": [],
				"risk": 0.00575
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "cpe-match",
					"matcher": "go-module-matcher",
					"searchedBy": {
						"namespace": "nvd:cpe",
						"cpes": [
							"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
						],
						"package": {
							"name": "stdlib",
							"version": "go1.24.7"
						}
					},
					"found": {
						"vulnerabilityID": "CVE-2025-61727",
						"versionConstraint": "< 1.24.11,>= 1.25.0, < 1.25.5 (unknown)",
						"cpes": [
							"cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"
						]
					},
					"fix": {
						"suggestedVersion": "1.24.11"
					}
				}
			],
			"artifact": {
				"id": "4dabb1831b2a3337",
				"name": "stdlib",
				"version": "go1.24.7",
				"type": "go-module",
				"locations": [
					{
						"path": "/xray",
						"layerID": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
						"accessPath": "/xray",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "go",
				"licenses": [
					"BSD-3-Clause"
				],
				"cpes": [
					"cpe:2.3:a:golang:go:1.24.7:-:*:*:*:*:*:*"
				],
				"purl": "pkg:golang/stdlib@1.24.7",
				"upstreams": [],
				"metadataType": "GolangBinMetadata",
				"metadata": {
					"goCompiledVersion": "go1.24.7",
					"architecture": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1293",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1293.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Low",
				"urls": [],
				"description": "If the value passed to os.path.expandvars() is user-controlled aperformance degradation is possible when expanding environmentvariables. (CVE-2025-6075)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-6075",
						"epss": 0.00018,
						"percentile": 0.03852,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-6075",
						"cwe": "CWE-400",
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"3.9.25-1.amzn2023.0.1"
					],
					"state": "fixed",
					"available": [
						{
							"version": "3.9.25-1.amzn2023.0.1",
							"date": "2025-12-08",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.0054
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-6075",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-6075",
					"namespace": "nvd:cpe",
					"severity": "Low",
					"urls": [
						"https://github.com/python/cpython/commit/2e6150adccaaf5bd95d4c19dfd04a36e0b325d8c",
						"https://github.com/python/cpython/commit/5dceb93486176e6b4a6d9754491005113eb23427",
						"https://github.com/python/cpython/commit/631ba3407e3348ccd56ce5160c4fb2c5dc5f4d84",
						"https://github.com/python/cpython/commit/892747b4cf0f95ba8beb51c0d0658bfaa381ebca",
						"https://github.com/python/cpython/commit/9ab89c026aa9611c4b0b67c288b8303a480fe742",
						"https://github.com/python/cpython/commit/c8a5f3435c342964e0a432cc9fb448b7dbecd1ba",
						"https://github.com/python/cpython/commit/f029e8db626ddc6e3a3beea4eff511a71aaceb5c",
						"https://github.com/python/cpython/issues/136065",
						"https://mail.python.org/archives/list/security-announce@python.org/thread/IUP5QJ6D4KK6ULHOMPC7DPNKRYQTQNLA/"
					],
					"description": "If the value passed to os.path.expandvars() is user-controlled a \nperformance degradation is possible when expanding environment \nvariables.",
					"cvss": [
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:L/AC:L/AT:P/PR:H/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 1.8
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-6075",
							"epss": 0.00018,
							"percentile": 0.03852,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-6075",
							"cwe": "CWE-400",
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3",
							"version": "0:3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1293",
						"versionConstraint": "< 3.9.25-1.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.25-1.amzn2023.0.1"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3.9",
							"version": "3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1293",
						"versionConstraint": "< 3.9.25-1.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.25-1.amzn2023.0.1"
					}
				}
			],
			"artifact": {
				"id": "53142fbc22afa0ee",
				"name": "python3",
				"version": "3.9.23-1.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"Python"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:python3:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/python3@3.9.23-1.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=python3.9-3.9.23-1.amzn2023.0.3.src.rpm",
				"upstreams": [
					{
						"name": "python3.9",
						"version": "3.9.23-1.amzn2023.0.3"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1293",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1293.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Low",
				"urls": [],
				"description": "If the value passed to os.path.expandvars() is user-controlled aperformance degradation is possible when expanding environmentvariables. (CVE-2025-6075)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-6075",
						"epss": 0.00018,
						"percentile": 0.03852,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-6075",
						"cwe": "CWE-400",
						"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"type": "Secondary"
					}
				],
				"fix": {
					"versions": [
						"3.9.25-1.amzn2023.0.1"
					],
					"state": "fixed",
					"available": [
						{
							"version": "3.9.25-1.amzn2023.0.1",
							"date": "2025-12-08",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.0054
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-6075",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-6075",
					"namespace": "nvd:cpe",
					"severity": "Low",
					"urls": [
						"https://github.com/python/cpython/commit/2e6150adccaaf5bd95d4c19dfd04a36e0b325d8c",
						"https://github.com/python/cpython/commit/5dceb93486176e6b4a6d9754491005113eb23427",
						"https://github.com/python/cpython/commit/631ba3407e3348ccd56ce5160c4fb2c5dc5f4d84",
						"https://github.com/python/cpython/commit/892747b4cf0f95ba8beb51c0d0658bfaa381ebca",
						"https://github.com/python/cpython/commit/9ab89c026aa9611c4b0b67c288b8303a480fe742",
						"https://github.com/python/cpython/commit/c8a5f3435c342964e0a432cc9fb448b7dbecd1ba",
						"https://github.com/python/cpython/commit/f029e8db626ddc6e3a3beea4eff511a71aaceb5c",
						"https://github.com/python/cpython/issues/136065",
						"https://mail.python.org/archives/list/security-announce@python.org/thread/IUP5QJ6D4KK6ULHOMPC7DPNKRYQTQNLA/"
					],
					"description": "If the value passed to os.path.expandvars() is user-controlled a \nperformance degradation is possible when expanding environment \nvariables.",
					"cvss": [
						{
							"source": "cna@python.org",
							"type": "Secondary",
							"version": "4.0",
							"vector": "CVSS:4.0/AV:L/AC:L/AT:P/PR:H/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
							"metrics": {
								"baseScore": 1.8
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-6075",
							"epss": 0.00018,
							"percentile": 0.03852,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-6075",
							"cwe": "CWE-400",
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3-libs",
							"version": "0:3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1293",
						"versionConstraint": "< 3.9.25-1.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.25-1.amzn2023.0.1"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "python3.9",
							"version": "3.9.23-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1293",
						"versionConstraint": "< 3.9.25-1.amzn2023.0.1 (rpm)"
					},
					"fix": {
						"suggestedVersion": "3.9.25-1.amzn2023.0.1"
					}
				}
			],
			"artifact": {
				"id": "cf6bc97c27b835db",
				"name": "python3-libs",
				"version": "3.9.23-1.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"Python"
				],
				"cpes": [
					"cpe:2.3:a:python3-libs:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3-libs:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_libs:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3_libs:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3-libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:python3:python3_libs:3.9.23-1.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/python3-libs@3.9.23-1.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=python3.9-3.9.23-1.amzn2023.0.3.src.rpm",
				"upstreams": [
					{
						"name": "python3.9",
						"version": "3.9.23-1.amzn2023.0.3"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1322",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1322.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "crypto/x509: excluded subdomain constraint does not restrict wildcard SANsAn excluded subdomain constraint in a certificate chain does not restrict the usage of wildcard SANs in the leaf certificate. For example a constraint that excludes the subdomain test.example.com does not prevent a leaf certificate from claiming the SAN *.example.com. (CVE-2025-61727)Within HostnameError.Error(), when constructing an error string, there is no limit to the number of hosts that will be printed out. Furthermore, the error string is constructed by repeated string concatenation, leading to quadratic runtime. Therefore, a certificate provided by a malicious actor can result in excessive resource consumption. (CVE-2025-61729)",
				"cvss": [],
				"epss": [
					{
						"cve": "CVE-2025-61727",
						"epss": 0.0001,
						"percentile": 0.0085,
						"date": "2026-01-16"
					},
					{
						"cve": "CVE-2025-61729",
						"epss": 0.00015,
						"percentile": 0.02311,
						"date": "2026-01-16"
					}
				],
				"cwes": [
					{
						"cve": "CVE-2025-61727",
						"cwe": "CWE-295",
						"source": "nvd@nist.gov",
						"type": "Primary"
					},
					{
						"cve": "CVE-2025-61729",
						"cwe": "CWE-295",
						"source": "nvd@nist.gov",
						"type": "Primary"
					}
				],
				"fix": {
					"versions": [
						"2.73-1.amzn2023.0.5"
					],
					"state": "fixed",
					"available": [
						{
							"version": "2.73-1.amzn2023.0.5",
							"date": "2026-01-07",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0.005
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-61727",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61727",
					"namespace": "nvd:cpe",
					"severity": "Medium",
					"urls": [
						"https://go.dev/cl/723900",
						"https://go.dev/issue/76442",
						"https://groups.google.com/g/golang-announce/c/8FJoBkPddm4",
						"https://pkg.go.dev/vuln/GO-2025-4175"
					],
					"description": "An excluded subdomain constraint in a certificate chain does not restrict the usage of wildcard SANs in the leaf certificate. For example a constraint that excludes the subdomain test.example.com does not prevent a leaf certificate from claiming the SAN *.example.com.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
							"metrics": {
								"baseScore": 6.5,
								"exploitabilityScore": 3.9,
								"impactScore": 2.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-61727",
							"epss": 0.0001,
							"percentile": 0.0085,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-61727",
							"cwe": "CWE-295",
							"source": "nvd@nist.gov",
							"type": "Primary"
						}
					]
				},
				{
					"id": "CVE-2025-61729",
					"dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2025-61729",
					"namespace": "nvd:cpe",
					"severity": "High",
					"urls": [
						"https://go.dev/cl/725920",
						"https://go.dev/issue/76445",
						"https://groups.google.com/g/golang-announce/c/8FJoBkPddm4",
						"https://pkg.go.dev/vuln/GO-2025-4155"
					],
					"description": "Within HostnameError.Error(), when constructing an error string, there is no limit to the number of hosts that will be printed out. Furthermore, the error string is constructed by repeated string concatenation, leading to quadratic runtime. Therefore, a certificate provided by a malicious actor can result in excessive resource consumption.",
					"cvss": [
						{
							"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							"type": "Secondary",
							"version": "3.1",
							"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
							"metrics": {
								"baseScore": 7.5,
								"exploitabilityScore": 3.9,
								"impactScore": 3.6
							},
							"vendorMetadata": {}
						}
					],
					"epss": [
						{
							"cve": "CVE-2025-61729",
							"epss": 0.00015,
							"percentile": 0.02311,
							"date": "2026-01-16"
						}
					],
					"cwes": [
						{
							"cve": "CVE-2025-61729",
							"cwe": "CWE-295",
							"source": "nvd@nist.gov",
							"type": "Primary"
						}
					]
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "libcap",
							"version": "0:2.73-1.amzn2023.0.3"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1322",
						"versionConstraint": "< 2.73-1.amzn2023.0.5 (rpm)"
					},
					"fix": {
						"suggestedVersion": "2.73-1.amzn2023.0.5"
					}
				}
			],
			"artifact": {
				"id": "7144ea2d6d07b6a6",
				"name": "libcap",
				"version": "2.73-1.amzn2023.0.3",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"BSD-3-Clause OR GPL-2.0-only"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:libcap:2.73-1.amzn2023.0.3:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcap:libcap:2.73-1.amzn2023.0.3:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/libcap@2.73-1.amzn2023.0.3?arch=aarch64&distro=amzn-2023&upstream=libcap-2.73-1.amzn2023.0.3.src.rpm",
				"upstreams": [],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1317",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1317.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "wcurl path traversal with percent-encoded slashesURLs containing percent-encoded slashes (/ or \\) can trick wcurl into saving the output file outside of the current directory without the user explicitly asking for it. (CVE-2025-11563)",
				"cvss": [],
				"fix": {
					"versions": [
						"8.11.1-4.amzn2023.0.3"
					],
					"state": "fixed",
					"available": [
						{
							"version": "8.11.1-4.amzn2023.0.3",
							"date": "2025-12-08",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-11563",
					"dataSource": "nvd",
					"namespace": "nvd:cpe",
					"severity": "Unknown",
					"urls": [],
					"cvss": []
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "curl-minimal",
							"version": "0:8.11.1-4.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1317",
						"versionConstraint": "< 8.11.1-4.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.11.1-4.amzn2023.0.3"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "curl",
							"version": "8.11.1-4.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1317",
						"versionConstraint": "< 8.11.1-4.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.11.1-4.amzn2023.0.3"
					}
				}
			],
			"artifact": {
				"id": "c47bdb31cff84b87",
				"name": "curl-minimal",
				"version": "8.11.1-4.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"curl"
				],
				"cpes": [
					"cpe:2.3:a:curl-minimal:curl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl-minimal:curl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl_minimal:curl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl_minimal:curl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:curl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:curl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl:curl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:curl:curl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/curl-minimal@8.11.1-4.amzn2023.0.1?arch=aarch64&distro=amzn-2023&upstream=curl-8.11.1-4.amzn2023.0.1.src.rpm",
				"upstreams": [
					{
						"name": "curl",
						"version": "8.11.1-4.amzn2023.0.1"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1317",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1317.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Medium",
				"urls": [],
				"description": "wcurl path traversal with percent-encoded slashesURLs containing percent-encoded slashes (/ or \\) can trick wcurl into saving the output file outside of the current directory without the user explicitly asking for it. (CVE-2025-11563)",
				"cvss": [],
				"fix": {
					"versions": [
						"8.11.1-4.amzn2023.0.3"
					],
					"state": "fixed",
					"available": [
						{
							"version": "8.11.1-4.amzn2023.0.3",
							"date": "2025-12-08",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0
			},
			"relatedVulnerabilities": [
				{
					"id": "CVE-2025-11563",
					"dataSource": "nvd",
					"namespace": "nvd:cpe",
					"severity": "Unknown",
					"urls": [],
					"cvss": []
				}
			],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "libcurl-minimal",
							"version": "0:8.11.1-4.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1317",
						"versionConstraint": "< 8.11.1-4.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.11.1-4.amzn2023.0.3"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "curl",
							"version": "8.11.1-4.amzn2023.0.1"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1317",
						"versionConstraint": "< 8.11.1-4.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "8.11.1-4.amzn2023.0.3"
					}
				}
			],
			"artifact": {
				"id": "b8ae6614b32b272a",
				"name": "libcurl-minimal",
				"version": "8.11.1-4.amzn2023.0.1",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"curl"
				],
				"cpes": [
					"cpe:2.3:a:libcurl-minimal:libcurl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl-minimal:libcurl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl_minimal:libcurl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl_minimal:libcurl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:libcurl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:libcurl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl:libcurl-minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*",
					"cpe:2.3:a:libcurl:libcurl_minimal:8.11.1-4.amzn2023.0.1:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/libcurl-minimal@8.11.1-4.amzn2023.0.1?arch=aarch64&distro=amzn-2023&upstream=curl-8.11.1-4.amzn2023.0.1.src.rpm",
				"upstreams": [
					{
						"name": "curl",
						"version": "8.11.1-4.amzn2023.0.1"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		},
		{
			"vulnerability": {
				"id": "ALAS2023-2025-1266",
				"dataSource": "https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1266.html",
				"namespace": "amazon:distro:amazonlinux:2023",
				"severity": "Low",
				"urls": [],
				"description": "LZ4 through 1.10.0 allows attackers to cause a denial of service (application crash) or possibly have unspecified other impact when the application processes untrusted LZ4 frames. For example, LZ4F_createCDict_advanced in lib/lz4frame.c mishandles NULL checks. (CVE-2025-62813)",
				"cvss": [],
				"fix": {
					"versions": [
						"1.9.4-1.amzn2023.0.3"
					],
					"state": "fixed",
					"available": [
						{
							"version": "1.9.4-1.amzn2023.0.3",
							"date": "2025-11-10",
							"kind": "advisory"
						}
					]
				},
				"advisories": [],
				"risk": 0
			},
			"relatedVulnerabilities": [],
			"matchDetails": [
				{
					"type": "exact-direct-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "lz4-libs",
							"version": "0:1.9.4-1.amzn2023.0.2"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1266",
						"versionConstraint": "< 1.9.4-1.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "1.9.4-1.amzn2023.0.3"
					}
				},
				{
					"type": "exact-indirect-match",
					"matcher": "rpm-matcher",
					"searchedBy": {
						"distro": {
							"type": "amazonlinux",
							"version": "2023"
						},
						"package": {
							"name": "lz4",
							"version": "1.9.4-1.amzn2023.0.2"
						},
						"namespace": "amazon:distro:amazonlinux:2023"
					},
					"found": {
						"vulnerabilityID": "ALAS2023-2025-1266",
						"versionConstraint": "< 1.9.4-1.amzn2023.0.3 (rpm)"
					},
					"fix": {
						"suggestedVersion": "1.9.4-1.amzn2023.0.3"
					}
				}
			],
			"artifact": {
				"id": "8e09aad1d5f6c097",
				"name": "lz4-libs",
				"version": "1.9.4-1.amzn2023.0.2",
				"type": "rpm",
				"locations": [
					{
						"path": "/var/lib/rpm/rpmdb.sqlite",
						"layerID": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
						"accessPath": "/var/lib/rpm/rpmdb.sqlite",
						"annotations": {
							"evidence": "primary"
						}
					}
				],
				"language": "",
				"licenses": [
					"GPLv2+ and BSD"
				],
				"cpes": [
					"cpe:2.3:a:amazonlinux:lz4-libs:1.9.4-1.amzn2023.0.2:*:*:*:*:*:*:*",
					"cpe:2.3:a:amazonlinux:lz4_libs:1.9.4-1.amzn2023.0.2:*:*:*:*:*:*:*",
					"cpe:2.3:a:lz4-libs:lz4-libs:1.9.4-1.amzn2023.0.2:*:*:*:*:*:*:*",
					"cpe:2.3:a:lz4-libs:lz4_libs:1.9.4-1.amzn2023.0.2:*:*:*:*:*:*:*",
					"cpe:2.3:a:lz4_libs:lz4-libs:1.9.4-1.amzn2023.0.2:*:*:*:*:*:*:*",
					"cpe:2.3:a:lz4_libs:lz4_libs:1.9.4-1.amzn2023.0.2:*:*:*:*:*:*:*",
					"cpe:2.3:a:lz4:lz4-libs:1.9.4-1.amzn2023.0.2:*:*:*:*:*:*:*",
					"cpe:2.3:a:lz4:lz4_libs:1.9.4-1.amzn2023.0.2:*:*:*:*:*:*:*"
				],
				"purl": "pkg:rpm/amzn/lz4-libs@1.9.4-1.amzn2023.0.2?arch=aarch64&distro=amzn-2023&upstream=lz4-1.9.4-1.amzn2023.0.2.src.rpm",
				"upstreams": [
					{
						"name": "lz4",
						"version": "1.9.4-1.amzn2023.0.2"
					}
				],
				"metadataType": "RpmMetadata",
				"metadata": {
					"epoch": null,
					"modularityLabel": ""
				}
			}
		}
	],
	"source": {
		"type": "image",
		"target": {
			"userInput": "amazon/aws-xray-daemon@sha256:5c412cdaa6da7635f02a287be17a110fe3d31dc3cedafd9fd5d4d4a5fd6f4f74",
			"imageID": "sha256:74680d7c4a11e74bb2defc905a9d23e20f477c2a05ab6c1cefbb86d770ce3e98",
			"manifestDigest": "sha256:abef2a71061fa775c55008b15b8007962d41f7b3d09d78b3afef1612b220cc40",
			"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
			"tags": [],
			"imageSize": 192140768,
			"layers": [
				{
					"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
					"digest": "sha256:8e13f4827d845d0e7c1db08609c44893a8364520d236fc291b1a1d722284873d",
					"size": 182085593
				},
				{
					"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
					"digest": "sha256:15b4a90e9852d635e8539c7c5fbc3a46eac0b5cb98622e6902f033a9e18f1faa",
					"size": 9830584
				},
				{
					"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
					"digest": "sha256:7c1743acefa41a87042e616f25be8d55d8fbdf3c1e8136ad6f771048dd1748f8",
					"size": 741
				},
				{
					"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
					"digest": "sha256:5ca39681e139571df828bd85000dd4f81ba6d7f67db1db098a7c3aea1bdf8ed6",
					"size": 222597
				},
				{
					"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
					"digest": "sha256:85cbebf8ad5ab98b06b79ac2c2a023445afbe25f6bad10fa5c089d6cd3a58bb8",
					"size": 1253
				},
				{
					"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
					"digest": "sha256:63123a4c4becaf3f8fc8aaa580d936fe6d9a8507cab70ca02db6c01a3dcb0847",
					"size": 0
				}
			],
			"manifest": "eyJzY2hlbWFWZXJzaW9uIjoyLCJtZWRpYVR5cGUiOiJhcHBsaWNhdGlvbi92bmQuZG9ja2VyLmRpc3RyaWJ1dGlvbi5tYW5pZmVzdC52Mitqc29uIiwiY29uZmlnIjp7Im1lZGlhVHlwZSI6ImFwcGxpY2F0aW9uL3ZuZC5kb2NrZXIuY29udGFpbmVyLmltYWdlLnYxK2pzb24iLCJzaXplIjoyMzkwLCJkaWdlc3QiOiJzaGEyNTY6NzQ2ODBkN2M0YTExZTc0YmIyZGVmYzkwNWE5ZDIzZTIwZjQ3N2MyYTA1YWI2YzFjZWZiYjg2ZDc3MGNlM2U5OCJ9LCJsYXllcnMiOlt7Im1lZGlhVHlwZSI6ImFwcGxpY2F0aW9uL3ZuZC5kb2NrZXIuaW1hZ2Uucm9vdGZzLmRpZmYudGFyLmd6aXAiLCJzaXplIjoxODc3MDg0MTYsImRpZ2VzdCI6InNoYTI1Njo4ZTEzZjQ4MjdkODQ1ZDBlN2MxZGIwODYwOWM0NDg5M2E4MzY0NTIwZDIzNmZjMjkxYjFhMWQ3MjIyODQ4NzNkIn0seyJtZWRpYVR5cGUiOiJhcHBsaWNhdGlvbi92bmQuZG9ja2VyLmltYWdlLnJvb3Rmcy5kaWZmLnRhci5nemlwIiwic2l6ZSI6OTgzMjQ0OCwiZGlnZXN0Ijoic2hhMjU2OjE1YjRhOTBlOTg1MmQ2MzVlODUzOWM3YzVmYmMzYTQ2ZWFjMGI1Y2I5ODYyMmU2OTAyZjAzM2E5ZTE4ZjFmYWEifSx7Im1lZGlhVHlwZSI6ImFwcGxpY2F0aW9uL3ZuZC5kb2NrZXIuaW1hZ2Uucm9vdGZzLmRpZmYudGFyLmd6aXAiLCJzaXplIjozMDcyLCJkaWdlc3QiOiJzaGEyNTY6N2MxNzQzYWNlZmE0MWE4NzA0MmU2MTZmMjViZThkNTVkOGZiZGYzYzFlODEzNmFkNmY3NzEwNDhkZDE3NDhmOCJ9LHsibWVkaWFUeXBlIjoiYXBwbGljYXRpb24vdm5kLmRvY2tlci5pbWFnZS5yb290ZnMuZGlmZi50YXIuZ3ppcCIsInNpemUiOjIyNzMyOCwiZGlnZXN0Ijoic2hhMjU2OjVjYTM5NjgxZTEzOTU3MWRmODI4YmQ4NTAwMGRkNGY4MWJhNmQ3ZjY3ZGIxZGIwOThhN2MzYWVhMWJkZjhlZDYifSx7Im1lZGlhVHlwZSI6ImFwcGxpY2F0aW9uL3ZuZC5kb2NrZXIuaW1hZ2Uucm9vdGZzLmRpZmYudGFyLmd6aXAiLCJzaXplIjo0NjA4LCJkaWdlc3QiOiJzaGEyNTY6ODVjYmViZjhhZDVhYjk4YjA2Yjc5YWMyYzJhMDIzNDQ1YWZiZTI1ZjZiYWQxMGZhNWMwODlkNmNkM2E1OGJiOCJ9LHsibWVkaWFUeXBlIjoiYXBwbGljYXRpb24vdm5kLmRvY2tlci5pbWFnZS5yb290ZnMuZGlmZi50YXIuZ3ppcCIsInNpemUiOjI1NjAsImRpZ2VzdCI6InNoYTI1Njo2MzEyM2E0YzRiZWNhZjNmOGZjOGFhYTU4MGQ5MzZmZTZkOWE4NTA3Y2FiNzBjYTAyZGI2YzAxYTNkY2IwODQ3In1dfQ==",
			"config": "eyJhcmNoaXRlY3R1cmUiOiJhcm02NCIsImNvbmZpZyI6eyJVc2VyIjoieHJheSIsIkV4cG9zZWRQb3J0cyI6eyIyMDAwL3RjcCI6e30sIjIwMDAvdWRwIjp7fX0sIkVudiI6WyJQQVRIPS91c3IvbG9jYWwvc2JpbjovdXNyL2xvY2FsL2JpbjovdXNyL3NiaW46L3Vzci9iaW46L3NiaW46L2JpbiJdLCJFbnRyeXBvaW50IjpbIi94cmF5IiwiLXQiLCIwLjAuMC4wOjIwMDAiLCItYiIsIjAuMC4wLjA6MjAwMCJdLCJXb3JraW5nRGlyIjoiLyJ9LCJjcmVhdGVkIjoiMjAyNS0wOS0xOFQyMzoyOTozMC40MTA1MTAwNzNaIiwiaGlzdG9yeSI6W3siY3JlYXRlZCI6IjIwMjUtMDktMTBUMjA6MjU6MzNaIiwiY3JlYXRlZF9ieSI6IkNPUFkgL3Jvb3Rmcy8gLyAjIGJ1aWxka2l0IiwiY29tbWVudCI6ImJ1aWxka2l0LmRvY2tlcmZpbGUudjAifSx7ImNyZWF0ZWQiOiIyMDI1LTA5LTEwVDIwOjI1OjMzWiIsImNyZWF0ZWRfYnkiOiJDTUQgW1wiL2Jpbi9iYXNoXCJdIiwiY29tbWVudCI6ImJ1aWxka2l0LmRvY2tlcmZpbGUudjAiLCJlbXB0eV9sYXllciI6dHJ1ZX0seyJjcmVhdGVkIjoiMjAyNS0wOS0xOFQyMzoyOTozMC4yMDU0NzEyMzhaIiwiY3JlYXRlZF9ieSI6IkNPUFkgL3dvcmtzcGFjZS94cmF5IC4gIyBidWlsZGtpdCIsImNvbW1lbnQiOiJidWlsZGtpdC5kb2NrZXJmaWxlLnYwIn0seyJjcmVhdGVkIjoiMjAyNS0wOS0xOFQyMzoyOTozMC4yMTkxMDY3NzFaIiwiY3JlYXRlZF9ieSI6IkNPUFkgL2V0Yy9wYXNzd2QgL2V0Yy9wYXNzd2QgIyBidWlsZGtpdCIsImNvbW1lbnQiOiJidWlsZGtpdC5kb2NrZXJmaWxlLnYwIn0seyJjcmVhdGVkIjoiMjAyNS0wOS0xOFQyMzoyOTozMC4yMzY1NjA2MTNaIiwiY3JlYXRlZF9ieSI6IkNPUFkgL2V0Yy9zc2wvY2VydHMvY2EtY2VydGlmaWNhdGVzLmNydCAvZXRjL3NzbC9jZXJ0cy8gIyBidWlsZGtpdCIsImNvbW1lbnQiOiJidWlsZGtpdC5kb2NrZXJmaWxlLnYwIn0seyJjcmVhdGVkIjoiMjAyNS0wOS0xOFQyMzoyOTozMC4yNDkxNTk3MDlaIiwiY3JlYXRlZF9ieSI6IkNPUFkgcGtnL2NmZy55YW1sIC9ldGMvYW1hem9uL3hyYXkvY2ZnLnlhbWwgIyBidWlsZGtpdCIsImNvbW1lbnQiOiJidWlsZGtpdC5kb2NrZXJmaWxlLnYwIn0seyJjcmVhdGVkIjoiMjAyNS0wOS0xOFQyMzoyOTozMC40MTA1MTAwNzNaIiwiY3JlYXRlZF9ieSI6IlJVTiAvYmluL3NoIC1jIGxuIC1zIC94cmF5IC91c3IvYmluL3hyYXkgIyBidWlsZGtpdCIsImNvbW1lbnQiOiJidWlsZGtpdC5kb2NrZXJmaWxlLnYwIn0seyJjcmVhdGVkIjoiMjAyNS0wOS0xOFQyMzoyOTozMC40MTA1MTAwNzNaIiwiY3JlYXRlZF9ieSI6IlVTRVIgeHJheSIsImNvbW1lbnQiOiJidWlsZGtpdC5kb2NrZXJmaWxlLnYwIiwiZW1wdHlfbGF5ZXIiOnRydWV9LHsiY3JlYXRlZCI6IjIwMjUtMDktMThUMjM6Mjk6MzAuNDEwNTEwMDczWiIsImNyZWF0ZWRfYnkiOiJFTlRSWVBPSU5UIFtcIi94cmF5XCIgXCItdFwiIFwiMC4wLjAuMDoyMDAwXCIgXCItYlwiIFwiMC4wLjAuMDoyMDAwXCJdIiwiY29tbWVudCI6ImJ1aWxka2l0LmRvY2tlcmZpbGUudjAiLCJlbXB0eV9sYXllciI6dHJ1ZX0seyJjcmVhdGVkIjoiMjAyNS0wOS0xOFQyMzoyOTozMC40MTA1MTAwNzNaIiwiY3JlYXRlZF9ieSI6IkVYUE9TRSBcdTAwMjZ7W3t7MjUgMH0gezI1IDB9fV0gMHhjMDAxMjQyMTQwfSIsImNvbW1lbnQiOiJidWlsZGtpdC5kb2NrZXJmaWxlLnYwIiwiZW1wdHlfbGF5ZXIiOnRydWV9LHsiY3JlYXRlZCI6IjIwMjUtMDktMThUMjM6Mjk6MzAuNDEwNTEwMDczWiIsImNyZWF0ZWRfYnkiOiJFWFBPU0UgXHUwMDI2e1t7ezI2IDB9IHsyNiAwfX1dIDB4YzAwMTI0MjE0MH0iLCJjb21tZW50IjoiYnVpbGRraXQuZG9ja2VyZmlsZS52MCIsImVtcHR5X2xheWVyIjp0cnVlfV0sIm9zIjoibGludXgiLCJyb290ZnMiOnsidHlwZSI6ImxheWVycyIsImRpZmZfaWRzIjpbInNoYTI1Njo4ZTEzZjQ4MjdkODQ1ZDBlN2MxZGIwODYwOWM0NDg5M2E4MzY0NTIwZDIzNmZjMjkxYjFhMWQ3MjIyODQ4NzNkIiwic2hhMjU2OjE1YjRhOTBlOTg1MmQ2MzVlODUzOWM3YzVmYmMzYTQ2ZWFjMGI1Y2I5ODYyMmU2OTAyZjAzM2E5ZTE4ZjFmYWEiLCJzaGEyNTY6N2MxNzQzYWNlZmE0MWE4NzA0MmU2MTZmMjViZThkNTVkOGZiZGYzYzFlODEzNmFkNmY3NzEwNDhkZDE3NDhmOCIsInNoYTI1Njo1Y2EzOTY4MWUxMzk1NzFkZjgyOGJkODUwMDBkZDRmODFiYTZkN2Y2N2RiMWRiMDk4YTdjM2FlYTFiZGY4ZWQ2Iiwic2hhMjU2Ojg1Y2JlYmY4YWQ1YWI5OGIwNmI3OWFjMmMyYTAyMzQ0NWFmYmUyNWY2YmFkMTBmYTVjMDg5ZDZjZDNhNThiYjgiLCJzaGEyNTY6NjMxMjNhNGM0YmVjYWYzZjhmYzhhYWE1ODBkOTM2ZmU2ZDlhODUwN2NhYjcwY2EwMmRiNmMwMWEzZGNiMDg0NyJdfX0=",
			"repoDigests": [
				"amazon/aws-xray-daemon@sha256:5c412cdaa6da7635f02a287be17a110fe3d31dc3cedafd9fd5d4d4a5fd6f4f74"
			],
			"architecture": "arm64",
			"os": "linux"
		}
	},
	"distro": {
		"name": "amazonlinux",
		"version": "2023",
		"idLike": [
			"fedora"
		]
	},
	"descriptor": {
		"name": "grype",
		"version": "0.104.3",
		"configuration": {
			"output": [
				"json"
			],
			"file": "",
			"pretty": false,
			"distro": "",
			"add-cpes-if-none": false,
			"output-template-file": "",
			"check-for-app-update": true,
			"only-fixed": false,
			"only-notfixed": false,
			"ignore-wontfix": "",
			"platform": "",
			"search": {
				"scope": "squashed",
				"unindexed-archives": false,
				"indexed-archives": true
			},
			"ignore": [
				{
					"vulnerability": "",
					"include-aliases": false,
					"reason": "",
					"namespace": "",
					"fix-state": "",
					"package": {
						"name": "kernel-headers",
						"version": "",
						"language": "",
						"type": "rpm",
						"location": "",
						"upstream-name": "kernel"
					},
					"vex-status": "",
					"vex-justification": "",
					"match-type": "exact-indirect-match"
				},
				{
					"vulnerability": "",
					"include-aliases": false,
					"reason": "",
					"namespace": "",
					"fix-state": "",
					"package": {
						"name": "linux(-.*)?-headers-.*",
						"version": "",
						"language": "",
						"type": "deb",
						"location": "",
						"upstream-name": "linux.*"
					},
					"vex-status": "",
					"vex-justification": "",
					"match-type": "exact-indirect-match"
				},
				{
					"vulnerability": "",
					"include-aliases": false,
					"reason": "",
					"namespace": "",
					"fix-state": "",
					"package": {
						"name": "linux-libc-dev",
						"version": "",
						"language": "",
						"type": "deb",
						"location": "",
						"upstream-name": "linux"
					},
					"vex-status": "",
					"vex-justification": "",
					"match-type": "exact-indirect-match"
				}
			],
			"exclude": [],
			"externalSources": {
				"enable": false,
				"maven": {
					"searchUpstreamBySha1": true,
					"baseUrl": "https://search.maven.org/solrsearch/select",
					"rateLimit": 300000000
				}
			},
			"match": {
				"java": {
					"using-cpes": false
				},
				"jvm": {
					"using-cpes": true
				},
				"dotnet": {
					"using-cpes": false
				},
				"golang": {
					"using-cpes": false,
					"always-use-cpe-for-stdlib": true,
					"allow-main-module-pseudo-version-comparison": false
				},
				"javascript": {
					"using-cpes": false
				},
				"python": {
					"using-cpes": false
				},
				"ruby": {
					"using-cpes": false
				},
				"rust": {
					"using-cpes": false
				},
				"stock": {
					"using-cpes": true
				}
			},
			"fail-on-severity": "",
			"registry": {
				"insecure-skip-tls-verify": false,
				"insecure-use-http": false,
				"ca-cert": ""
			},
			"show-suppressed": false,
			"by-cve": false,
			"SortBy": {
				"sort-by": "risk"
			},
			"name": "",
			"default-image-pull-source": "",
			"from": null,
			"vex-documents": [],
			"vex-add": [],
			"match-upstream-kernel-headers": false,
			"fix-channel": {
				"redhat-eus": {
					"apply": "auto",
					"versions": ">= 8.0"
				}
			},
			"timestamp": true,
			"db": {
				"cache-dir": "/home/phd/.cache/grype/db",
				"update-url": "https://grype.anchore.io/databases",
				"ca-cert": "",
				"auto-update": true,
				"validate-by-hash-on-start": true,
				"validate-age": true,
				"max-allowed-built-age": 432000000000000,
				"require-update-check": false,
				"update-available-timeout": 30000000000,
				"update-download-timeout": 300000000000,
				"max-update-check-frequency": 7200000000000
			},
			"exp": {},
			"dev": {
				"db": {
					"debug": false
				}
			}
		},
		"db": {
			"status": {
				"schemaVersion": "v6.1.3",
				"from": "https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.3_2026-01-17T00:30:09Z_1768630489.tar.zst?checksum=sha256%3A3868756195d813884e4a9e1c6e774d2e850c14fd8513343a606c7258a74be12f",
				"built": "2026-01-17T06:14:49Z",
				"path": "/home/phd/.cache/grype/db/6/vulnerability.db",
				"valid": true
			},
			"providers": {
				"alma": {
					"captured": "2026-01-17T00:30:15Z",
					"input": "xxh64:17a0c6f3df4823cb"
				},
				"alpine": {
					"captured": "2026-01-17T00:30:19Z",
					"input": "xxh64:a92ca2bd65d8464c"
				},
				"amazon": {
					"captured": "2026-01-17T00:30:16Z",
					"input": "xxh64:66a58f6103ea9598"
				},
				"arch": {
					"captured": "2026-01-17T00:30:13Z",
					"input": "xxh64:d32287f88606f686"
				},
				"bitnami": {
					"captured": "2026-01-17T00:30:14Z",
					"input": "xxh64:812a726336f02cfb"
				},
				"chainguard": {
					"captured": "2026-01-17T00:30:19Z",
					"input": "xxh64:36f5b072a3f9bafa"
				},
				"chainguard-libraries": {
					"captured": "2026-01-17T00:30:20Z",
					"input": "xxh64:acd73cb3a3f8b83e"
				},
				"debian": {
					"captured": "2026-01-17T00:30:25Z",
					"input": "xxh64:683d97a0501851a1"
				},
				"echo": {
					"captured": "2026-01-17T00:30:11Z",
					"input": "xxh64:fce3b4264dd8e18d"
				},
				"epss": {
					"captured": "2026-01-17T00:30:18Z",
					"input": "xxh64:eb8cc080625b71a6"
				},
				"github": {
					"captured": "2026-01-17T00:30:30Z",
					"input": "xxh64:a5396c7b418884d6"
				},
				"kev": {
					"captured": "2026-01-17T00:30:16Z",
					"input": "xxh64:4d63e5d7b1afb4c0"
				},
				"mariner": {
					"captured": "2026-01-17T00:30:20Z",
					"input": "xxh64:ad210dd69ddecf47"
				},
				"minimos": {
					"captured": "2026-01-17T00:30:09Z",
					"input": "xxh64:a6afeb2de41d34b9"
				},
				"nvd": {
					"captured": "2026-01-17T00:34:09Z",
					"input": "xxh64:98a90feac90ad9da"
				},
				"oracle": {
					"captured": "2026-01-17T00:30:18Z",
					"input": "xxh64:12c88d6a651eb394"
				},
				"rhel": {
					"captured": "2026-01-17T00:31:14Z",
					"input": "xxh64:f78b7951420fdd10"
				},
				"sles": {
					"captured": "2026-01-17T00:30:43Z",
					"input": "xxh64:56f870d4020b712a"
				},
				"ubuntu": {
					"captured": "2026-01-17T00:30:36Z",
					"input": "xxh64:2f30ba10de6ce15a"
				},
				"wolfi": {
					"captured": "2026-01-17T00:30:10Z",
					"input": "xxh64:eb1871ec3c4a746d"
				}
			}
		},
		"timestamp": "2026-01-17T04:27:51.908758794-05:00"
	}
}
'''
l = w = c = 0 

linhas = data.split('\n')
for linha in linhas:
    w += len(linha.split())
    c += len(linha)
    l += 1
    
print (l, w, c)