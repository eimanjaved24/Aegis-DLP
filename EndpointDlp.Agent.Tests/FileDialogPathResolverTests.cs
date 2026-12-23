using System.IO;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

public class FileDialogPathResolverTests
{
    private static FileDialogPathResolver With(string[] recent, string[]? files = null, List<int>? waits = null) =>
        new(n => recent.Take(n).ToList(), _ => files ?? Array.Empty<string>(), ms => waits?.Add(ms));

    [Theory]
    [InlineData("report")]        // extensions hidden
    [InlineData("report.docx")]   // extensions shown
    [InlineData("REPORT")]
    public void BareName_BecomesTheRecordedPath(string shown) =>
        Assert.Equal(new[] { @"C:\Docs\report.docx" }, With(new[] { @"C:\Docs\report.docx" }).Resolve(new[] { shown }));

    [Fact]
    public void FullPath_IsKept_WithoutALookup()
    {
        var resolver = new FileDialogPathResolver(_ => throw new InvalidOperationException(), _ => Array.Empty<string>(), _ => { });
        Assert.Equal(new[] { @"C:\a.txt" }, resolver.Resolve(new[] { @"C:\a.txt" }));
    }

    // Cancelled, or the same name in another folder picked longer ago.
    [Fact]
    public void OlderEntryOfTheSameName_IsNotUsed()
    {
        var waits = new List<int>();
        var resolver = With(new[] { @"C:\New\other.txt", @"C:\Old\report.docx" }, waits: waits);
        Assert.Equal(new[] { "report" }, resolver.Resolve(new[] { "report" }));
        Assert.True(waits.Sum() is > 0 and <= 1000);
    }

    [Fact]
    public void EntryWrittenJustAfterClose_IsFound()
    {
        var reads = 0;
        var resolver = new FileDialogPathResolver(
            _ => ++reads < 3 ? new[] { @"C:\x.txt" } : new[] { @"C:\Docs\report.pdf" }, _ => Array.Empty<string>(), _ => { });
        Assert.Equal(new[] { @"C:\Docs\report.pdf" }, resolver.Resolve(new[] { "report" }));
    }

    [Fact]
    public void SeveralFiles_AreFoundBesideTheRecordedOne_UnlessAmbiguous()
    {
        var resolver = With(new[] { @"C:\Docs\a.txt", @"C:\Other\z.txt", @"C:\Other\y.txt" },
            new[] { @"C:\Docs\a.txt", @"C:\Docs\b.xlsx", @"C:\Docs\c.txt", @"C:\Docs\c.pdf" });
        Assert.Equal(new[] { @"C:\Docs\a.txt", @"C:\Docs\b.xlsx", "c" }, resolver.Resolve(new[] { "a", "b", "c" }));
    }

    [Fact]
    public void FailedLookup_KeepsTheName()
    {
        var resolver = new FileDialogPathResolver(_ => throw new UnauthorizedAccessException(), _ => Array.Empty<string>(), _ => { });
        Assert.Equal(new[] { "report" }, resolver.Resolve(new[] { "report" }));
    }

    [Theory]
    [InlineData(new byte[] { 4, 0, 1, 1, 0, 0 }, true)]
    [InlineData(new byte[] { 0, 0 }, true)]
    [InlineData(new byte[] { 4, 0, 1, 1 }, false)]        // no terminator
    [InlineData(new byte[] { 200, 0, 1, 1, 0, 0 }, false)] // item longer than the data
    [InlineData(new byte[] { 1, 0, 0, 0 }, false)]
    [InlineData(new byte[0], false)]
    public void TruncatedLists_AreRejected(byte[] pidl, bool ok) =>
        Assert.Equal(ok, FileDialogPathResolver.IsWellFormed(pidl));
}
