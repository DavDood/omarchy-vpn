// Proton VPN: how `protonvpn` formats what it prints, and the rows built
// from it.
const { test, eq, Shared, Proton } = require("../harness.js")

test("parseProtonStatus reads the labelled block", () => {
  const status = Proton.parseProtonStatus([
    "Status: Connected",
    "Server: NL#42",
    "Country: Netherlands",
    "Load: 40%",
    "Protocol: WireGuard"
  ].join("\n"))
  eq(status.connected, true)
  eq(status.server, "NL#42")
  eq(status.country, "Netherlands")
  eq(status.load, "40%")
  eq(status.protocol, "WireGuard")
})

test("parseProtonStatus splits the combined server-and-place field", () => {
  const status = Proton.parseProtonStatus("Status: Connected\nServer: CH#1129 in Zurich, Switzerland")
  eq(status.server, "CH#1129")
  eq(status.city, "Zurich")
  eq(status.country, "Switzerland")
  eq(Proton.protonSummary(status), "CH#1129 · Zurich, Switzerland")
})

test("parseProtonStatus reads the older bare sentence", () => {
  const status = Proton.parseProtonStatus("Connected to NL#42")
  eq(status.connected, true)
  eq(status.server, "NL#42")
})

test("parseProtonStatus treats disconnected and noise as not connected", () => {
  eq(Proton.parseProtonStatus("Status: Disconnected").connected, false)
  eq(Proton.parseProtonStatus("").connected, false)
  eq(Proton.parseProtonStatus("garbage\n\n---").connected, false)
  eq(Proton.parseProtonStatus("").statusText, "Disconnected")
  eq(Proton.protonSummary(Proton.parseProtonStatus("")), "Not connected")
})

test("parseProtonCountries skips the header, the rule, and the notice", () => {
  eq(Proton.parseProtonCountries([
    "Server list is outdated, updating...",
    "Country                  Code",
    "-----------------------  ----",
    "Netherlands              NL",
    "United States            US"
  ].join("\n")), [
    { name: "Netherlands", code: "NL" },
    { name: "United States", code: "US" }
  ])
})

test("parseProtonConfig reads the two-column table", () => {
  const config = Proton.parseProtonConfig([
    "Setting                  Value",
    "-----------------------  ------------",
    "netshield                malware-only",
    "kill-switch              off"
  ].join("\n"))
  eq(config.loaded, true)
  eq(config.values["netshield"], "malware-only")
  eq(config.values["kill-switch"], "off")
  eq(Proton.parseProtonConfig("").loaded, false)
})

test("protonToggles reports mode-carrying settings as on", () => {
  const config = Proton.parseProtonConfig("netshield  malware-only\nkill-switch  advanced")
  const toggles = Proton.protonToggles(config)
  eq(toggles.map(t => t.key), ["kill-switch", "netshield", "port-forwarding"])
  eq(toggles[0].value, true)
  eq(toggles[0].detail, "Mode: advanced")
  eq(toggles[1].value, true)
  eq(toggles[1].detail, "Blocking: malware-only")
  eq(toggles[2].value, false)
  eq(Proton.protonToggles(Proton.parseProtonConfig("")), [])
})

test("protonToggleArgs restores the remembered mode instead of a default", () => {
  // Switching NetShield off and on again must not silently upgrade a
  // deliberate "malware-only" to the wider default.
  eq(Proton.protonToggleArgs("netshield", true, "malware-only"),
    ["config", "set", "netshield", "malware-only"])
  eq(Proton.protonToggleArgs("netshield", true, ""),
    ["config", "set", "netshield", "malware-ads-trackers"])
  eq(Proton.protonToggleArgs("kill-switch", true, ""),
    ["config", "set", "kill-switch", "standard"])
  eq(Proton.protonToggleArgs("netshield", false, "malware-only"),
    ["config", "set", "netshield", "off"])
  eq(Proton.protonToggleArgs("nonsense", true, ""), [])
})

test("protonModes remembers the last non-off value", () => {
  const first = Proton.protonModes(Proton.parseProtonConfig("netshield  malware-only"), {})
  eq(first["netshield"], "malware-only")
  const after = Proton.protonModes(Proton.parseProtonConfig("netshield  off"), first)
  eq(after["netshield"], "malware-only")
})

test("protonCountryTargets puts favorites first and filters over name and code", () => {
  const countries = [
    { name: "Netherlands", code: "NL" },
    { name: "Switzerland", code: "CH" }
  ]
  eq(Proton.protonCountryTargets(countries, ["CH"], "").map(t => t.label),
    ["Switzerland", "Netherlands"])
  eq(Proton.protonCountryTargets(countries, ["CH"], "nl").map(t => t.label), ["Netherlands"])
  eq(Proton.protonCountryTargets(countries, [], "zzz"), [])
  eq(Proton.protonCountryTargets(countries, [], "")[0].args, ["--country", "NL"])
})

test("favoriteCodes normalises and de-duplicates", () => {
  eq(Shared.favoriteCodes(" ch , NL ,ch, "), ["CH", "NL"])
  eq(Shared.favoriteCodes(null), [])
})

// Signed out, every subcommand that needs an account is refused this way and
// exits 2, while `protonvpn status` exits 0 the whole time — so this is the
// only thing that tells the backend to stop asking.
test("protonAuthRequired reads the CLI's refusals", () => {
  eq(Proton.protonAuthRequired(
    "Error: Authentication required to view feature status. Please sign in with 'protonvpn signin'"), true)
  eq(Proton.protonAuthRequired("Error: Authentication required to list countries."), true)
  eq(Proton.protonAuthRequired("You are not logged in"), true)
  eq(Proton.protonAuthRequired(""), false)
  eq(Proton.protonAuthRequired(null), false)
  // A refusal is not the same as a tool that is unwell, and only the first of
  // these should stop the poll asking again.
  eq(Proton.protonAuthRequired("Error: could not reach the Proton VPN API"), false)
  eq(Proton.protonAuthRequired("Status: Disconnected"), false)
})

// Two overlapping `protonvpn` processes destroy the stored session (see
// protonCli), so the shape of the argv matters as much as the arguments in it.
test("protonCli queues every invocation behind one lock", () => {
  const command = Proton.protonCli(["connect", "NL"])
  eq(command[0], "sh")
  eq(command[1], "-c")
  eq(command[2], 'exec flock -w 60 "${XDG_RUNTIME_DIR:-$HOME/.cache}/omarchy-vpn-protonvpn.lock" protonvpn "$@"')
  // $0 names the shell; the CLI's own arguments start at $1.
  eq(command.slice(3), ["protonvpn", "connect", "NL"])
})

test("protonCli takes no arguments as a bare subcommandless call", () => {
  eq(Proton.protonCli([]).length, 4)
  eq(Proton.protonCli().length, 4)
})

test("protonNextRead asks for one thing at a time, status first", () => {
  const owed = { statusDue: true, configLoaded: false, countriesLoaded: false }
  eq(Proton.protonNextRead(owed), "status")
  eq(Proton.protonNextRead(Object.assign({}, owed, { statusDue: false })), "config")
  eq(Proton.protonNextRead({ configLoaded: true }), "countries")
  eq(Proton.protonNextRead({ configLoaded: true, countriesLoaded: true }), "")
})

test("protonNextRead starts nothing while this instance has a call out", () => {
  eq(Proton.protonNextRead({ busy: true, statusDue: true }), "")
})

// A signed-out CLI refuses both of these for as long as nobody signs in, and
// each refusal costs a Python start.
test("protonNextRead stops asking for what needs an account when signed out", () => {
  eq(Proton.protonNextRead({ signedOut: true }), "")
  eq(Proton.protonNextRead({ signedOut: true, statusDue: true }), "status")
})

// The poll's probe; see protonTunnel and protonProbe for why it exists (#42).
test("protonTunnel reads nothing from a machine with no Proton tunnel", () => {
  // `nmcli -t -f NAME,STATE connection show --active`, verbatim, on a plain Wi-Fi link.
  eq(Proton.protonTunnel("dmk-14992:activated\nlo:activated\n"), "")
  eq(Proton.protonTunnel(""), "")
  eq(Proton.protonTunnel(null), "")
})

test("protonTunnel fingerprints the Proton connection with its state", () => {
  eq(Proton.protonTunnel("dmk-14992:activated\nProtonVPN CH#1129:activating\nlo:activated\n"),
    "ProtonVPN CH#1129:activating")
  // Same name, different state: a connect started at a terminal finishing.
  eq(Proton.protonTunnel("ProtonVPN CH#1129:activated"), "ProtonVPN CH#1129:activated")
  eq(Proton.protonTunnel("ProtonVPN Connection:activated"), "ProtonVPN Connection:activated")
})

test("protonTunnel ignores the kill switch's own connections", () => {
  // These stay active while the tunnel is down; counting them would hide a drop.
  eq(Proton.protonTunnel([
    "pvpn-killswitch:activated",
    "pvpn-killswitch-ipv6:activated",
    "pvpn-killswitch-perm:activated"
  ].join("\n")), "")
})

test("protonTunnel undoes nmcli's terse escaping and orders what it finds", () => {
  eq(Proton.protonTunnel("ProtonVPN a\\:b:activated"), "ProtonVPN a:b:activated")
  eq(Proton.protonTunnel("ProtonVPN NL#2:activated\nProtonVPN CH#1:deactivating"),
    "ProtonVPN CH#1:deactivating\nProtonVPN NL#2:activated")
})

const probe = (state) => Proton.protonProbe(Object.assign({ exitCode: 0, sinceStatus: 0 }, state))

test("protonProbe asks only when the fingerprint moves", () => {
  const up = "ProtonVPN CH#1:activated"
  eq(probe({ raw: "lo:activated", lastTunnel: "", sinceStatus: 40 }), { statusDue: false, lastTunnel: "" })
  eq(probe({ raw: up, lastTunnel: "ProtonVPN CH#1:activated", sinceStatus: 40 }), { statusDue: false, lastTunnel: up })
  eq(probe({ raw: up, lastTunnel: "" }), { statusDue: true, lastTunnel: up })
  eq(probe({ raw: up, lastTunnel: "ProtonVPN CH#1:activating" }), { statusDue: true, lastTunnel: up })
  eq(probe({ raw: "", lastTunnel: up }), { statusDue: true, lastTunnel: "" })
})

test("protonProbe records without asking when a read is already under way", () => {
  // Startup, and every action the widget settles itself: the status is being
  // read regardless, so a moved fingerprint is not news.
  eq(probe({ raw: "ProtonVPN CH#1:activated", lastTunnel: undefined }),
    { statusDue: false, lastTunnel: "ProtonVPN CH#1:activated" })
})

// A keyring that is failing is the one thing this must not hammer.
test("protonProbe backs off to once a minute after a failed read", () => {
  eq(probe({ raw: "ProtonVPN CH#1:activated", lastTunnel: null, sinceStatus: 1 }),
    { statusDue: false, lastTunnel: null })
  eq(probe({ raw: "ProtonVPN CH#1:activated", lastTunnel: null, sinceStatus: 4 }),
    { statusDue: true, lastTunnel: "ProtonVPN CH#1:activated" })
})

test("protonProbe backs off to once a minute when nmcli cannot answer", () => {
  eq(probe({ exitCode: 127, lastTunnel: "", sinceStatus: 1 }), { statusDue: false, lastTunnel: null })
  eq(probe({ exitCode: 127, lastTunnel: "", sinceStatus: 4 }), { statusDue: true, lastTunnel: null })
})

test("protonProbe never asks a signed-out CLI", () => {
  eq(probe({ signedOut: true, raw: "ProtonVPN CH#1:activated", lastTunnel: "" }), { statusDue: false, lastTunnel: "" })
  eq(probe({ signedOut: true, exitCode: 1, sinceStatus: 99, lastTunnel: null }), { statusDue: false, lastTunnel: null })
})

const sessionId = "00000000-1111-4222-8333-444444444444"
const sleepTunnel = "ProtonVPN IE#81:activated:" + sessionId

test("wake recovery remembers one activated Proton session by UUID", () => {
  eq(Proton.protonResumeSession(sleepTunnel), { server: "IE#81", uuid: sessionId })
  eq(Proton.protonTunnel(sleepTunnel), "ProtonVPN IE#81:activated")
  for (const text of ["", sleepTunnel.replace("activated", "deactivating"),
    sleepTunnel + "\n" + sleepTunnel, sleepTunnel.replace(sessionId, "unknown"),
    sleepTunnel.replace("IE#81", "Connection"), sleepTunnel.replace("IE", "<img>")]) {
    eq(Proton.protonResumeSession(text), null)
  }
})

test("only the current status command's explicit expiration warrants disconnect", () => {
  const expired = "2026-12-18T11:38:21.071431+00:00 | proton.vpn.connection.states:404 | WARNING | Reached connection error state: ExpiredCertificate (None)"
  eq(Proton.protonCertificateExpired(expired), true)
  eq(Proton.protonCertificateExpired("WARNING | CREDENTIALS.CERTIFICATE:REQUIRE_REFRESH | Current certificate will expire."), false)
  eq(Proton.protonCertificateExpired("Status: Connected"), false)
  eq(Proton.protonResumeNext("check", 124, true, 1), "disconnect")
  eq(Proton.protonResumeNext("check", 0, false, 1), "idle")
  eq(Proton.protonResumeNext("check", 124, false, 1), "unchecked")
})

test("wake recovery is bounded and a changed target supersedes every step", () => {
  const next = (step, code, attempts = 1) => Proton.protonResumeNext(step, code, false, attempts)
  eq(next("route", 1), "route")
  eq(next("route", 1, 20), "unavailable")
  eq(next("route", 0), "check")
  eq(next("disconnect", 1), "failed")
  eq(next("disconnect", 0), "connect")
  eq(next("connect", 1), "connect")
  eq(next("connect", 1, 2), "failed")
  eq(next("connect", 0), "verify")
  eq(next("verify", 1), "verify")
  eq(next("verify", 1, 2), "failed")
  eq(next("verify", 0), "done")
  for (const step of ["check", "disconnect", "connect", "verify"]) eq(next(step, 77), "idle")
})

test("recovery commands recheck the live session immediately before acting", () => {
  const fs = require("fs")
  const path = require("path")
  const { spawnSync } = require("child_process")
  const dir = fs.mkdtempSync(path.join(require("os").tmpdir(), "proton-resume-"))
  try {
    fs.writeFileSync(path.join(dir, "nmcli"), '#!/bin/sh\nprintf "%s\\n" "$SNAPSHOT"\n', { mode: 0o700 })
    for (const tool of ["protonvpn", "curl"]) {
      fs.writeFileSync(path.join(dir, tool), '#!/bin/sh\nprintf "%s\\n" "$@"\n', { mode: 0o700 })
    }
    const run = (step, snapshot) => {
      const result = spawnSync("bash", [path.join(__dirname, "../../bin/proton-resume-step"), step, "IE#81", sessionId], {
        env: { ...process.env, PATH: dir + ":" + process.env.PATH, SNAPSHOT: snapshot }, encoding: "utf8"
      })
      return [result.status, result.stdout.trim().split("\n").filter(Boolean)]
    }
    const old = sleepTunnel + ":proton0"
    const replacement = old.replace(sessionId, "00000000-0000-4000-8000-000000000000")
    eq(run("check", old), [0, ["--verbose", "status"]])
    eq(run("disconnect", old), [0, ["disconnect"]])
    for (const snapshot of ["", replacement, old + "\n" + replacement]) eq(run("disconnect", snapshot), [77, []])
    eq(run("connect", old.replace("activated", "deactivating")), [75, []])
    eq(run("connect", replacement), [77, []])
    eq(run("connect", ""), [0, ["connect", "IE#81"]])
    eq(run("verify", replacement)[1].includes("if!proton0"), true)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
