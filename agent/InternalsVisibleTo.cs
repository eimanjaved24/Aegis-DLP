using System.Runtime.CompilerServices;

// Lets EndpointDlp.Agent.Tests call the `internal` gating methods on
// FileActivityWatcher (OnFsEvent/OnRenamed/TryScanForPii) directly with
// fake FileSystemEventArgs/RenamedEventArgs, instead of needing a real
// FileSystemWatcher on real Windows I/O just to prove the policy gate.
[assembly: InternalsVisibleTo("EndpointDlp.Agent.Tests")]

// tools/BrowserBrokerHarness (not shipped) drives BrowserExtensionBroker in
// real-browser tests and uses its test-only decision hook.
[assembly: InternalsVisibleTo("BrowserBrokerHarness")]
