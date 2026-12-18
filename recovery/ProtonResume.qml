pragma Singleton
import QtQuick
import Quickshell.Io
import "../model/Proton.js" as Proton

// There is one bar instance per monitor, but one sleep cycle and one VPN.
QtObject {
  id: root
  property bool enabled: false
  property var observed: null
  property var target: null
  property string step: "idle"
  property int attempts: 0
  property int deferred: 0
  property int generation: 0
  property var pendingManualAction: null
  property string error: ""
  readonly property bool repairing: ["disconnect", "connect", "verify"].indexOf(step) !== -1
  readonly property string progress: repairing ? "Recovering Proton VPN · " + target.server : ""
  signal refreshRequested()

  function cancel() {
    generation++
    delay.stop()
    step = "idle"
    target = null
    error = ""
  }

  // Even a newly spawned recovery process may not have acquired flock yet.
  // A manual action must run *after* that process, rather than racing it to
  // the lock. A second manual request supersedes the first on every monitor.
  function beforeManualAction(action) {
    cancel()
    observed = null
    pendingManualAction = worker.running ? action : null
    if (!pendingManualAction) action()
  }

  onEnabledChanged: if (!enabled) { cancel(); observed = null }

  readonly property Process sleepMonitor: Process {
    command: ["stdbuf", "-oL", "gdbus", "monitor", "--system", "--dest", "org.freedesktop.login1",
              "--object-path", "/org/freedesktop/login1"]
    running: root.enabled
    stdout: SplitParser {
      onRead: line => {
        if (line.endsWith("org.freedesktop.login1.Manager.PrepareForSleep (true,)")) {
          root.cancel()
          root.target = root.observed
          if (root.target) root.step = "asleep"
        } else if (line.endsWith("org.freedesktop.login1.Manager.PrepareForSleep (false,)") && root.step === "asleep") {
          root.schedule("route")
        }
      }
    }
  }

  function schedule(next) {
    attempts = step === next ? attempts + 1 : 1
    deferred = 0
    step = next
    delay.interval = next === "route" || next === "verify" || attempts > 1 ? 2000 : 0
    delay.restart()
  }

  readonly property Timer delay: Timer {
    onTriggered: {
      if (worker.running) { interval = 250; restart(); return }
      worker.generation = root.generation
      var helper = decodeURIComponent(Qt.resolvedUrl("../bin/proton-resume-step").toString().replace(/^file:\/\//, ""))
      var args = ["bash", helper, root.step, root.target.server, root.target.uuid]
      worker.command = root.step === "route" ? args : [
        "sh", "-c", 'exec flock -n -E 75 "' + Proton.PROTON_CLI_LOCK + '" "$@"', "proton-resume"
      ].concat(args)
      worker.running = true
    }
  }

  readonly property Process worker: Process {
    property int generation: -1
    stderr: StdioCollector { id: diagnostics; waitForEnd: true }
    // CLI stdout can include an IP address; it isn't needed to make a decision.
    onExited: function(code) {
      if (root.pendingManualAction) {
        var action = root.pendingManualAction
        root.pendingManualAction = null
        action()
        return
      }
      if (generation !== root.generation || !root.target) return
      if (code === 75 && root.deferred < 10) {
        root.deferred++
        root.delay.interval = 1000
        root.delay.restart()
        return
      }
      var next = code === 75 ? "failed"
        : Proton.protonResumeNext(root.step, code, Proton.protonCertificateExpired(diagnostics.text), root.attempts)
      if (["route", "check", "disconnect", "connect", "verify"].indexOf(next) !== -1) {
        root.schedule(next)
        return
      }
      var server = root.target.server
      var lastStep = root.step
      root.cancel()
      if (next === "failed") root.error = "Proton recovery failed for " + server + " (" + lastStep + ")."
      if (next === "unchecked") root.error = "Could not check Proton VPN after wake."
      if (next === "unavailable") root.error = "No network route to check Proton VPN after wake."
      if (["disconnect", "connect", "verify"].indexOf(lastStep) !== -1) root.refreshRequested()
    }
  }
}
