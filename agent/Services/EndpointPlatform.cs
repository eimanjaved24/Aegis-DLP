using System.Runtime.InteropServices;
using System.Text.Json.Serialization;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// What an endpoint tells the manager about itself (platform, OS, and which
// modules this agent really has there). Sent with register and heartbeat;
// a manager that does not know the fields ignores them.
public static class EndpointPlatforms
{
    public const string Windows = "windows";
    public const string Linux = "linux";
}

public static class CapabilityStatuses
{
    public const string Supported = "supported";
    public const string Partial = "partial";
    public const string Unsupported = "unsupported";
    public const string NotConfigured = "not_configured"; // exists, but switched off in the local configuration
    public const string Error = "error";                  // exists, but its OS interface is failing right now
}

// Monitoring and Enforcement are separate: a module can observe on a
// platform without being able to act there.
public sealed record ModuleCapability(
    [property: JsonPropertyName("monitoring")] string Monitoring,
    [property: JsonPropertyName("enforcement")] string Enforcement,
    [property: JsonPropertyName("detail")] string? Detail = null);

public sealed record EndpointPlatformReport(
    string Platform, string OsName, string Architecture, string? KernelVersion, IReadOnlyDictionary<string, ModuleCapability>? Capabilities);

public interface IEndpointPlatform
{
    EndpointPlatformReport Report();
}

// Windows reports no capability list: every module of this product exists
// there and the console says so.
public sealed class WindowsEndpointPlatform : IEndpointPlatform
{
    private static readonly EndpointPlatformReport Current = new(
        EndpointPlatforms.Windows, "Windows", RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(), null, null);

    public EndpointPlatformReport Report() => Current;
}

// Which policies this agent can carry out on its platform. Null reason =
// supported. Registered only where some policy types are not (Linux); with
// none registered every policy goes to PolicyWorker exactly as before.
public interface IPolicyCapabilities
{
    string? WhyUnsupported(PolicyItem policy);
}
