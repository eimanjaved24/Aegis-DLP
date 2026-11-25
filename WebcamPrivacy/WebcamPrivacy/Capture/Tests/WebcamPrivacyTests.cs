using System.Text.RegularExpressions;
using Xunit;
using static EndpointDlp.WebcamPrivacy.Capture.Tests.TestHelpers;

namespace EndpointDlp.WebcamPrivacy.Capture.Tests;

/// <summary>Guards for "frames stay in memory": no disk writes, no network, no image logging.</summary>
public class WebcamPrivacyTests
{
    // APIs that could persist or transmit an image. None may appear in the module's own sources.
    private static readonly Regex Forbidden = new(
        @"\bImWrite\b|\bImEncode\b|\bVideoWriter\b|\bFile\.(Write|Append|Create|Open|Copy)|\bFileStream\b|\bStreamWriter\b|\bHttpClient\b|\bWebRequest\b|\bSocket\b|\bTcpClient\b|\bSaveAsPng\b|\bBitmap\.Save",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    [Fact]
    public void LibrarySources_ContainNoDiskOrNetworkApis()
    {
        var dir = FindModuleDirectory();
        if (dir is null) return; // sources not next to the test binaries (e.g. packaged run): nothing to scan

        var offenders = new List<string>();
        foreach (var file in Directory.EnumerateFiles(dir, "*.cs", SearchOption.TopDirectoryOnly))
        {
            var lines = File.ReadAllLines(file);
            for (var i = 0; i < lines.Length; i++)
            {
                if (Forbidden.IsMatch(lines[i]))
                {
                    offenders.Add($"{Path.GetFileName(file)}:{i + 1}: {lines[i].Trim()}");
                }
            }
        }

        Assert.True(offenders.Count == 0, "Forbidden API found:\n" + string.Join("\n", offenders));
    }

    [Fact]
    public void LibraryAssembly_DoesNotReferenceNetworkingAssemblies()
    {
        var referenced = typeof(WebcamCaptureService).Assembly.GetReferencedAssemblies()
            .Select(a => a.Name ?? "")
            .ToList();

        Assert.DoesNotContain("System.Net.Http", referenced);
        Assert.DoesNotContain("System.Net.Sockets", referenced);
        Assert.DoesNotContain("System.Net.Requests", referenced);
        Assert.DoesNotContain("System.Net.WebClient", referenced);
    }

    [Fact]
    public async Task CapturingFrames_CreatesNoImageFilesInTheWorkingDirectory()
    {
        var before = Snapshot();
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);

        await service.StartAsync();
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 10));
        await service.StopAsync();

        var created = Snapshot().Except(before).ToList();
        Assert.True(created.Count == 0, "Unexpected new files: " + string.Join(", ", created));
    }

    [Fact]
    public async Task StatusAndErrors_NeverContainImageData()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        await service.StartAsync();
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 3));

        var text = service.GetStatus().ToString();

        // Counters and short messages only: far too small to hold even one 4x3 pixel array dump.
        Assert.True(text.Length < 600, $"status text is {text.Length} chars");
    }

    private static HashSet<string> Snapshot()
    {
        var files = new HashSet<string>();
        foreach (var root in new[] { Environment.CurrentDirectory })
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                foreach (var f in Directory.EnumerateFiles(root, "*", SearchOption.TopDirectoryOnly)
                             .Where(f => Regex.IsMatch(f, @"\.(png|jpe?g|bmp|tiff?|webp|raw|bin|mp4|avi)$", RegexOptions.IgnoreCase)))
                {
                    files.Add(f);
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        return files;
    }

    private static string? FindModuleDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "WebcamCaptureService.cs"))) return dir.FullName;

            var sibling = Path.Combine(dir.FullName, "WebcamPrivacy", "Capture");
            if (File.Exists(Path.Combine(sibling, "WebcamCaptureService.cs"))) return sibling;

            dir = dir.Parent;
        }

        return null;
    }
}
