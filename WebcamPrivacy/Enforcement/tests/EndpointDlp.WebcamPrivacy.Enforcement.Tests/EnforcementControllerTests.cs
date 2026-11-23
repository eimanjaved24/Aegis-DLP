using Xunit;

namespace EndpointDlp.WebcamPrivacy.Enforcement.Tests;

public class ActivationTests
{
    [Theory]
    [InlineData("phone")]
    [InlineData("camera")]
    [InlineData("PHONE")]
    public async Task Confirmed_detection_above_threshold_activates_blackout(string type)
    {
        await using var h = new Harness();
        var d = await h.Detect(type);

        Assert.Equal(EnforcementAction.BlackoutActivated, d.Action);
        Assert.True(h.Overlay.IsShown);
        Assert.Equal(1, h.Overlay.ShowCount);
        Assert.Equal(EnforcementStatus.Active, h.Controller.State.Status);
        Assert.Equal(type.ToLowerInvariant(), h.Controller.State.ActiveDetectionType);
        Assert.Equal(h.Time.GetUtcNow().AddSeconds(30), h.Controller.State.RestoreDeadline);
    }

    [Fact]
    public async Task Overlay_request_carries_message_restore_option_and_lifetime_backstop()
    {
        await using var h = new Harness(new() { BlackoutDurationSeconds = 20 });
        await h.Detect();

        var req = h.Overlay.LastRequest!;
        Assert.Equal(PrivacyEnforcementController.DefaultTitle, req.Title);
        Assert.Equal(PrivacyEnforcementController.DefaultMessage, req.Message);
        Assert.True(req.ShowManualRestore);
        Assert.Equal(TimeSpan.FromSeconds(20) + PrivacyEnforcementController.OverlayLifetimeGrace, req.MaxLifetime);
    }

    [Fact]
    public async Task Status_message_can_be_turned_off()
    {
        await using var h = new Harness(new() { ShowStatusMessage = false, ManualOverrideEnabled = false });
        await h.Detect();
        Assert.Null(h.Overlay.LastRequest!.Title);
        Assert.Null(h.Overlay.LastRequest.Message);
        Assert.False(h.Overlay.LastRequest.ShowManualRestore);
    }

    [Theory]
    [InlineData(0.59)]
    [InlineData(0.0)]
    public async Task Detection_below_confidence_threshold_never_triggers(double confidence)
    {
        await using var h = new Harness(new() { MinimumConfidence = 0.6, RequiredConsecutiveDetections = 1 });
        var d = await h.Detect(confidence: confidence);

        Assert.Equal(EnforcementAction.Ignored, d.Action);
        Assert.Equal("below_confidence_threshold", d.Reason);
        Assert.Equal(0, h.Overlay.ShowCount);
        Assert.Equal(EnforcementStatus.Idle, h.Controller.State.Status);
    }

    [Fact]
    public async Task Detection_exactly_at_threshold_triggers()
    {
        await using var h = new Harness(new() { MinimumConfidence = 0.6 });
        Assert.Equal(EnforcementAction.BlackoutActivated, (await h.Detect(confidence: 0.6)).Action);
    }

    [Fact]
    public async Task Untargeted_class_is_ignored()
    {
        await using var h = new Harness(new() { TargetDetectionClasses = ["phone"] });
        var d = await h.Detect("camera");
        Assert.Equal("class_not_targeted", d.Reason);
        Assert.False(h.Overlay.IsShown);
    }

    [Fact]
    public async Task Disabled_enforcement_ignores_everything()
    {
        await using var h = new Harness(new() { Enabled = false });
        var d = await h.Detect();
        Assert.Equal("enforcement_disabled", d.Reason);
        Assert.Equal(EnforcementStatus.Disabled, h.Controller.State.Status);
        Assert.Equal(0, h.Overlay.ShowCount);
    }

    [Fact]
    public async Task Blackout_disabled_records_log_only_and_never_shows_overlay()
    {
        await using var h = new Harness(new() { BlackoutEnabled = false });
        var d = await h.Detect();
        Assert.Equal(EnforcementAction.LogOnly, d.Action);
        Assert.Equal(0, h.Overlay.ShowCount);
        Assert.Equal("log_only", Assert.Single(h.Records).Action);
    }

    [Fact]
    public async Task Stale_and_future_events_do_not_trigger()
    {
        await using var h = new Harness(new() { MaxEventAgeSeconds = 30 });
        Assert.Equal("stale_event", (await h.Controller.HandleDetectionAsync(h.Event(age: TimeSpan.FromSeconds(31)))).Reason);
        var future = await h.Controller.HandleDetectionAsync(h.Event(age: TimeSpan.FromSeconds(-31)));
        Assert.Equal(EnforcementAction.Rejected, future.Action);
        Assert.Equal(0, h.Overlay.ShowCount);
    }

    [Fact]
    public async Task Invalid_event_is_rejected()
    {
        await using var h = new Harness();
        var bad = h.Event() with { Confidence = double.NaN };
        var d = await h.Controller.HandleDetectionAsync(bad);
        Assert.Equal(EnforcementAction.Rejected, d.Action);
        Assert.StartsWith("invalid_event", d.Reason);
        Assert.Equal(0, h.Overlay.ShowCount);
    }
}

public class ConsecutiveDetectionTests
{
    [Fact]
    public async Task Unconfirmed_detections_activate_only_on_the_required_count()
    {
        await using var h = new Harness(new() { RequiredConsecutiveDetections = 3 });

        var first = await h.Detect(confirmed: false);
        h.Time.Advance(TimeSpan.FromMilliseconds(400));
        var second = await h.Detect(confirmed: false);
        h.Time.Advance(TimeSpan.FromMilliseconds(400));
        var third = await h.Detect(confirmed: false);

        Assert.Equal(EnforcementAction.Counted, first.Action);
        Assert.Contains("1/3", first.Reason);
        Assert.Contains("2/3", second.Reason);
        Assert.Equal(EnforcementAction.BlackoutActivated, third.Action);
        Assert.Equal(1, h.Overlay.ShowCount);
    }

    [Fact]
    public async Task A_gap_longer_than_the_window_restarts_the_count()
    {
        await using var h = new Harness(new() { RequiredConsecutiveDetections = 2, ConsecutiveWindowSeconds = 3 });
        await h.Detect(confirmed: false);
        h.Time.Advance(TimeSpan.FromSeconds(4));
        var d = await h.Detect(confirmed: false);
        Assert.Contains("1/2", d.Reason);
        Assert.False(h.Overlay.IsShown);
    }

    [Fact]
    public async Task A_low_confidence_frame_breaks_the_run()
    {
        await using var h = new Harness(new() { RequiredConsecutiveDetections = 2 });
        await h.Detect(confirmed: false);
        await h.Detect(confidence: 0.2, confirmed: false);
        var d = await h.Detect(confirmed: false);
        Assert.Contains("1/2", d.Reason);
    }

    [Fact]
    public async Task Phone_and_camera_are_counted_separately()
    {
        await using var h = new Harness(new() { RequiredConsecutiveDetections = 2 });
        await h.Detect("phone", confirmed: false);
        var d = await h.Detect("camera", confirmed: false);
        Assert.Contains("1/2", d.Reason);
    }

    [Fact]
    public async Task Upstream_persistence_count_satisfies_the_requirement()
    {
        await using var h = new Harness(new() { RequiredConsecutiveDetections = 5 });
        var d = await h.Controller.HandleDetectionAsync(h.Event(confirmed: false, consecutive: 5));
        Assert.Equal(EnforcementAction.BlackoutActivated, d.Action);
    }
}

public class RepeatAndCooldownTests
{
    [Fact]
    public async Task Repeated_events_while_active_do_not_restart_or_extend_the_overlay()
    {
        await using var h = new Harness();
        await h.Detect();
        var deadline = h.Controller.State.RestoreDeadline;
        for (var i = 0; i < 10; i++)
        {
            h.Time.Advance(TimeSpan.FromSeconds(1));
            Assert.Equal(EnforcementAction.AlreadyActive, (await h.Detect()).Action);
        }
        Assert.Equal(1, h.Overlay.ShowCount);
        Assert.Equal(deadline, h.Controller.State.RestoreDeadline);
    }

    [Fact]
    public async Task Detections_during_cooldown_are_suppressed_then_allowed_after()
    {
        await using var h = new Harness(new() { CooldownSeconds = 10 });
        await h.Detect();
        await h.Controller.RestoreAsync(RestoreReason.Manual);
        Assert.Equal(EnforcementStatus.Cooldown, h.Controller.State.Status);

        h.Time.Advance(TimeSpan.FromSeconds(9));
        Assert.Equal(EnforcementAction.SuppressedByCooldown, (await h.Detect()).Action);
        Assert.Equal(1, h.Overlay.ShowCount);

        h.Time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(EnforcementAction.BlackoutActivated, (await h.Detect()).Action);
        Assert.Equal(2, h.Overlay.ShowCount);
    }

    [Fact]
    public async Task Zero_cooldown_allows_immediate_reactivation()
    {
        await using var h = new Harness(new() { CooldownSeconds = 0 });
        await h.Detect();
        await h.Controller.RestoreAsync(RestoreReason.Manual);
        Assert.Equal(EnforcementAction.BlackoutActivated, (await h.Detect()).Action);
    }

    [Fact]
    public async Task Concurrent_events_activate_exactly_once()
    {
        await using var h = new Harness();
        var decisions = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => Task.Run(() => h.Detect())));

        Assert.Equal(1, h.Overlay.ShowCount);
        Assert.Single(decisions, d => d.Action == EnforcementAction.BlackoutActivated);
        Assert.All(decisions.Where(d => d.Action != EnforcementAction.BlackoutActivated),
            d => Assert.Equal(EnforcementAction.AlreadyActive, d.Action));
    }
}

public class RestorationTests
{
    [Fact]
    public async Task Blackout_restores_automatically_when_the_duration_expires()
    {
        await using var h = new Harness(new() { BlackoutDurationSeconds = 30 });
        await h.Detect();

        h.Time.Advance(TimeSpan.FromSeconds(29));
        Assert.True(h.Overlay.IsShown);

        h.Time.Advance(TimeSpan.FromSeconds(1));
        await Harness.WaitUntil(() => h.Controller.State.Status != EnforcementStatus.Active);

        Assert.False(h.Overlay.IsShown);
        Assert.Equal("timeout", h.Controller.State.LastReason);
        Assert.Contains(h.Records, r => r is { Action: "restored", Reason: "timeout" });
    }

    [Fact]
    public async Task Stale_timer_from_an_earlier_blackout_does_not_end_a_newer_one()
    {
        await using var h = new Harness(new() { BlackoutDurationSeconds = 30, CooldownSeconds = 0 });
        await h.Detect();
        h.Time.Advance(TimeSpan.FromSeconds(20));
        await h.Controller.RestoreAsync(RestoreReason.Manual);
        await h.Detect(); // new blackout, deadline 30s from now

        h.Time.Advance(TimeSpan.FromSeconds(10)); // the first blackout's old deadline
        await Task.Delay(50);
        Assert.Equal(EnforcementStatus.Active, h.Controller.State.Status);
    }

    [Fact]
    public async Task Manual_restore_restores_immediately()
    {
        await using var h = new Harness();
        await h.Detect();
        var d = await h.Controller.RestoreAsync(RestoreReason.Manual);
        Assert.Equal(EnforcementAction.Restored, d.Action);
        Assert.Equal("manual_restore", d.Reason);
        Assert.False(h.Overlay.IsShown);
    }

    [Fact]
    public async Task Manual_restore_can_be_disabled_but_emergency_restore_cannot()
    {
        await using var h = new Harness(new() { ManualOverrideEnabled = false });
        await h.Detect();

        var manual = await h.Controller.RestoreAsync(RestoreReason.Manual);
        Assert.Equal(EnforcementAction.RestoreDenied, manual.Action);
        Assert.True(h.Overlay.IsShown);

        var emergency = await h.Controller.RestoreAsync(RestoreReason.Emergency);
        Assert.Equal(EnforcementAction.Restored, emergency.Action);
        Assert.False(h.Overlay.IsShown);
    }

    [Theory]
    [InlineData(OverlayUserActionKind.ManualRestore, "manual_restore")]
    [InlineData(OverlayUserActionKind.EmergencyRestore, "emergency_restore")]
    [InlineData(OverlayUserActionKind.ClosedByUser, "overlay_closed_by_user")]
    [InlineData(OverlayUserActionKind.SelfExpired, "overlay_self_expired")]
    public async Task User_actions_on_the_overlay_restore(OverlayUserActionKind kind, string reason)
    {
        await using var h = new Harness();
        await h.Detect();
        h.Overlay.Raise(kind);
        await Harness.WaitUntil(() => h.Controller.State.Status != EnforcementStatus.Active);
        Assert.Equal(reason, h.Controller.State.LastReason);
    }

    [Fact]
    public async Task Closing_the_overlay_is_allowed_even_with_manual_override_disabled()
    {
        await using var h = new Harness(new() { ManualOverrideEnabled = false });
        await h.Detect();
        h.Overlay.Raise(OverlayUserActionKind.ClosedByUser);
        await Harness.WaitUntil(() => h.Controller.State.Status != EnforcementStatus.Active);
    }

    [Fact]
    public async Task Detection_clear_restores_when_configured()
    {
        await using var h = new Harness(new() { RestoreOnDetectionClear = true });
        await h.Detect();
        var d = await h.Controller.ClearDetectionAsync();
        Assert.Equal("detection_cleared", d.Reason);
        Assert.False(h.Overlay.IsShown);
    }

    [Fact]
    public async Task Detection_clear_keeps_blackout_when_not_configured()
    {
        await using var h = new Harness(new() { RestoreOnDetectionClear = false });
        await h.Detect();
        await h.Controller.ClearDetectionAsync();
        Assert.True(h.Overlay.IsShown);
        Assert.Equal(EnforcementStatus.Active, h.Controller.State.Status);
    }

    [Fact]
    public async Task Restore_when_nothing_is_active_is_a_no_op()
    {
        await using var h = new Harness();
        Assert.Equal("not_active", (await h.Controller.RestoreAsync(RestoreReason.Manual)).Reason);
    }
}

public class CancellationTests
{
    [Fact]
    public async Task Cancelling_during_activation_leaves_nothing_on_screen()
    {
        await using var h = new Harness();
        h.Overlay.ShowGate = new TaskCompletionSource();
        using var cts = new CancellationTokenSource();

        var pending = h.Controller.HandleDetectionAsync(h.Event(), cts.Token);
        await h.Overlay.ShowStarted.Task;
        Assert.True(h.Overlay.IsShown); // partially shown
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.False(h.Overlay.IsShown);
        Assert.Equal(EnforcementStatus.Idle, h.Controller.State.Status);
    }

    [Fact]
    public async Task Already_cancelled_token_never_shows()
    {
        await using var h = new Harness();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => h.Controller.HandleDetectionAsync(h.Event(), new CancellationToken(canceled: true)));
        Assert.Equal(0, h.Overlay.ShowCount);
    }

    [Fact]
    public async Task Next_detection_works_after_a_cancelled_one()
    {
        await using var h = new Harness();
        h.Overlay.ShowGate = new TaskCompletionSource();
        using var cts = new CancellationTokenSource();
        var pending = h.Controller.HandleDetectionAsync(h.Event(), cts.Token);
        await h.Overlay.ShowStarted.Task;
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);

        h.Overlay.ShowGate = null;
        Assert.Equal(EnforcementAction.BlackoutActivated, (await h.Detect()).Action);
    }
}

public class MultiMonitorTests
{
    private static readonly FakeDisplayProvider ThreeMonitors =
        new(FakeDisplayProvider.Left, FakeDisplayProvider.Primary, FakeDisplayProvider.Right);

    [Fact]
    public async Task Primary_monitor_only_by_default()
    {
        await using var h = new Harness(displays: ThreeMonitors);
        await h.Detect();
        Assert.Equal([FakeDisplayProvider.Primary], h.Overlay.LastRequest!.Displays);
        Assert.Equal(1, h.Controller.State.DisplaysCovered);
    }

    [Fact]
    public async Task All_monitors_when_configured()
    {
        await using var h = new Harness(new() { MonitorAllDisplays = true }, ThreeMonitors);
        await h.Detect();
        Assert.Equal(3, h.Overlay.LastRequest!.Displays.Count);
        Assert.Equal(3, h.Controller.State.DisplaysCovered);
    }

    [Fact]
    public async Task No_usable_display_fails_open()
    {
        await using var h = new Harness(displays: new FakeDisplayProvider { Displays = [] });
        var d = await h.Detect();
        Assert.Equal(EnforcementAction.ActivationFailed, d.Action);
        Assert.Equal("no_display_available", d.Reason);
        Assert.Equal(0, h.Overlay.ShowCount);
        Assert.NotEqual(EnforcementStatus.Active, h.Controller.State.Status);
    }

    [Fact]
    public async Task Display_enumeration_failure_fails_open()
    {
        await using var h = new Harness(displays: new FakeDisplayProvider { Throw = true });
        var d = await h.Detect();
        Assert.Equal("display_enumeration_failed", d.Reason);
        Assert.Equal(0, h.Overlay.ShowCount);
    }

    [Fact]
    public void Selector_uses_first_display_when_none_is_flagged_primary()
    {
        var a = FakeDisplayProvider.Left;
        var b = FakeDisplayProvider.Right;
        Assert.Equal([a], DisplaySelector.Select([a, b], allDisplays: false));
    }

    [Fact]
    public void Selector_drops_zero_sized_and_duplicate_displays()
    {
        var zero = new DisplayInfo("z", 0, 0, 0, 1080, false);
        var dup = FakeDisplayProvider.Primary with { DeviceName = "mirror" };
        var result = DisplaySelector.Select([zero, FakeDisplayProvider.Primary, dup, FakeDisplayProvider.Right], allDisplays: true);
        Assert.Equal([FakeDisplayProvider.Primary, FakeDisplayProvider.Right], result);
        Assert.Empty(DisplaySelector.Select(null, true));
    }
}

public class ConfigurationTests
{
    [Fact]
    public void Defaults_are_valid()
    {
        Assert.Empty(new PrivacyEnforcementOptions().Validate());
    }

    public static TheoryData<PrivacyEnforcementOptions, string> InvalidOptions => new()
    {
        { new() { MinimumConfidence = 1.5 }, "minimum_confidence" },
        { new() { MinimumConfidence = double.NaN }, "minimum_confidence" },
        { new() { RequiredConsecutiveDetections = 0 }, "required_consecutive_detections" },
        { new() { BlackoutDurationSeconds = 0 }, "blackout_duration_seconds" },
        { new() { BlackoutDurationSeconds = PrivacyEnforcementOptions.MaxBlackoutDurationSeconds + 1 }, "blackout_duration_seconds" },
        { new() { CooldownSeconds = -1 }, "cooldown_seconds" },
        { new() { ConsecutiveWindowSeconds = 0 }, "consecutive_window_seconds" },
        { new() { MaxEventAgeSeconds = 0 }, "max_event_age_seconds" },
        { new() { TargetDetectionClasses = [] }, "target_detection_classes" },
        { new() { TargetDetectionClasses = ["phone", "laptop"] }, "target_detection_classes" },
    };

    [Theory]
    [MemberData(nameof(InvalidOptions))]
    public void Invalid_values_are_reported(PrivacyEnforcementOptions options, string field)
    {
        Assert.Contains(options.Validate(), e => e.StartsWith(field));
    }

    [Fact]
    public async Task Invalid_configuration_fails_open()
    {
        await using var h = new Harness(new() { BlackoutDurationSeconds = 100_000 });
        var d = await h.Detect();
        Assert.Equal("invalid_configuration", d.Reason);
        Assert.Equal(EnforcementStatus.ConfigurationInvalid, h.Controller.State.Status);
        Assert.NotEmpty(h.Controller.State.ConfigurationErrors);
        Assert.Equal(0, h.Overlay.ShowCount);
    }

    [Theory]
    [InlineData(false, true)]   // enforcement turned off
    [InlineData(true, false)]   // blackout turned off
    public async Task Turning_enforcement_off_ends_an_active_blackout(bool enabled, bool blackout)
    {
        await using var h = new Harness();
        await h.Detect();
        await h.Controller.UpdateOptionsAsync(new() { Enabled = enabled, BlackoutEnabled = blackout });
        Assert.False(h.Overlay.IsShown);
        Assert.Equal("enforcement_disabled", h.Controller.State.LastReason);
    }

    [Fact]
    public async Task Pushing_invalid_configuration_ends_an_active_blackout()
    {
        await using var h = new Harness();
        await h.Detect();
        var errors = await h.Controller.UpdateOptionsAsync(new() { MinimumConfidence = -1 });
        Assert.NotEmpty(errors);
        Assert.False(h.Overlay.IsShown);
        Assert.Equal(EnforcementStatus.ConfigurationInvalid, h.Controller.State.Status);
    }

    [Fact]
    public void Options_parse_from_snake_case_json_and_reject_unknown_fields()
    {
        var o = PrivacyEnforcementOptions.FromJson("""
            {"enabled":true,"blackout_enabled":true,"minimum_confidence":0.8,"required_consecutive_detections":2,
             "blackout_duration_seconds":15,"cooldown_seconds":5,"restore_on_detection_clear":false,
             "manual_override_enabled":false,"monitor_all_displays":true,"target_detection_classes":["phone"]}
            """);
        Assert.Equal(0.8, o.MinimumConfidence);
        Assert.Equal(15, o.BlackoutDurationSeconds);
        Assert.True(o.MonitorAllDisplays);
        Assert.Equal(["phone"], o.TargetDetectionClasses);
        Assert.Empty(o.Validate());

        Assert.Throws<FormatException>(() => PrivacyEnforcementOptions.FromJson("""{"blackout_duraton_seconds":15}"""));
        Assert.Throws<FormatException>(() => PrivacyEnforcementOptions.FromJson("not json"));
    }
}

public class UiFailureTests
{
    [Fact]
    public async Task Overlay_activation_failure_fails_open()
    {
        await using var h = new Harness();
        h.Overlay.ThrowOnShow = new InvalidOperationException("simulated UI failure");

        var d = await h.Detect();

        Assert.Equal(EnforcementAction.ActivationFailed, d.Action);
        Assert.Equal("overlay_activation_failed", d.Reason);
        Assert.True(h.Overlay.HideCount >= 1); // cleanup was attempted
        Assert.Equal(EnforcementStatus.Idle, h.Controller.State.Status);
        Assert.Contains("InvalidOperationException", h.Controller.State.LastError);
        Assert.Equal("activation_failed", Assert.Single(h.Records).Action);
    }

    [Fact]
    public async Task Hung_overlay_activation_times_out_and_late_windows_are_removed()
    {
        await using var h = new Harness(operationTimeout: TimeSpan.FromSeconds(5));
        h.Overlay.ShowGate = new TaskCompletionSource();

        var pending = h.Detect();
        await h.Overlay.ShowStarted.Task;
        h.Time.Advance(TimeSpan.FromSeconds(5));
        var d = await pending;

        Assert.Equal("overlay_activation_timeout", d.Reason);
        Assert.NotEqual(EnforcementStatus.Active, h.Controller.State.Status);

        // The hung show finally completes and puts windows up; they are taken down.
        h.Overlay.ShowGate.SetResult();
        await Harness.WaitUntil(() => !h.Overlay.IsShown);
    }

    [Fact]
    public async Task Restore_retries_once_after_a_failure()
    {
        await using var h = new Harness();
        await h.Detect();
        h.Overlay.HideFailuresRemaining = 1;

        var d = await h.Controller.RestoreAsync(RestoreReason.Manual);

        Assert.Equal(EnforcementAction.Restored, d.Action);
        Assert.False(h.Overlay.IsShown);
    }

    [Fact]
    public async Task Persistent_restore_failure_still_ends_enforcement_and_is_reported()
    {
        await using var h = new Harness();
        await h.Detect();
        h.Overlay.HideFailuresRemaining = 10;

        var d = await h.Controller.RestoreAsync(RestoreReason.Emergency);

        Assert.Equal(EnforcementAction.RestoreFailed, d.Action);
        Assert.NotEqual(EnforcementStatus.Active, h.Controller.State.Status); // fail open
        Assert.NotNull(h.Controller.State.LastError);
        Assert.Equal("restore_failed", h.Records[^1].Action);
        Assert.Equal(PrivacyRestoreController.MaxAttempts, h.Overlay.HideCount);
    }

    [Fact]
    public async Task Overlay_that_will_not_go_away_is_reported()
    {
        await using var h = new Harness();
        await h.Detect();
        h.Overlay.HideLeavesShown = true;
        var d = await h.Controller.RestoreAsync(RestoreReason.Manual);
        Assert.Equal(EnforcementAction.RestoreFailed, d.Action);
        Assert.Contains("still shown", d.Reason);
        h.Overlay.HideLeavesShown = false;
    }

    [Fact]
    public async Task A_throwing_state_listener_does_not_break_enforcement()
    {
        await using var h = new Harness();
        h.Controller.StateChanged += (_, _) => throw new InvalidOperationException("listener bug");
        Assert.Equal(EnforcementAction.BlackoutActivated, (await h.Detect()).Action);
        Assert.Equal(EnforcementAction.Restored, (await h.Controller.RestoreAsync(RestoreReason.Manual)).Action);
    }
}

public class ShutdownTests
{
    [Fact]
    public async Task Shutdown_during_blackout_restores_the_screen()
    {
        var h = new Harness();
        await h.Detect();

        await h.Controller.DisposeAsync();

        Assert.False(h.Overlay.IsShown);
        Assert.Equal(EnforcementStatus.Stopped, h.Controller.State.Status);
        Assert.Contains(h.Records, r => r is { Action: "restored", Reason: "shutdown" });
    }

    [Fact]
    public async Task Events_after_shutdown_are_ignored_and_dispose_is_idempotent()
    {
        var h = new Harness();
        await h.Controller.DisposeAsync();
        await h.Controller.DisposeAsync();
        Assert.Equal("controller_stopped", (await h.Detect()).Reason);
        Assert.Equal(0, h.Overlay.ShowCount);
    }

    [Fact]
    public async Task Timer_after_shutdown_does_nothing()
    {
        var h = new Harness(new() { BlackoutDurationSeconds = 5 });
        await h.Detect();
        await h.Controller.DisposeAsync();
        var records = h.Records.Count;
        h.Time.Advance(TimeSpan.FromSeconds(10));
        await Task.Delay(50);
        Assert.Equal(records, h.Records.Count);
    }
}

public class EventContractTests
{
    private const string ContractExample = """
        {
          "event_id": "demo-event-001",
          "detection_type": "phone",
          "confidence": 0.94,
          "detected_at": "2026-11-23T18:30:00Z",
          "camera_id": "camera-0",
          "reason": "confirmed_phone_detection"
        }
        """;

    [Fact]
    public void Contract_example_parses_and_validates()
    {
        var e = PrivacyDetectionEvent.FromJson(ContractExample);
        Assert.Equal("demo-event-001", e.EventId);
        Assert.True(e.TryGetDetectionType(out var t));
        Assert.Equal(DetectionType.Phone, t);
        Assert.Equal(0.94, e.Confidence);
        Assert.Equal(new DateTimeOffset(2026, 11, 23, 18, 30, 0, TimeSpan.Zero), e.DetectedAt);
        Assert.Equal("camera-0", e.CameraId);
        Assert.Null(e.Validate());
    }

    [Fact]
    public void Unknown_fields_are_tolerated_for_forward_compatibility()
    {
        var e = PrivacyDetectionEvent.FromJson(ContractExample.Replace("\"camera_id\"", "\"bounding_box\":[1,2,3,4],\"camera_id\""));
        Assert.Null(e.Validate());
    }

    [Theory]
    [InlineData("\"event_id\": \"demo-event-001\",")]
    [InlineData("\"confidence\": 0.94,")]
    [InlineData("\"detected_at\": \"2026-11-23T18:30:00Z\",")]
    public void Missing_required_field_is_a_format_error(string field)
    {
        Assert.Throws<FormatException>(() => PrivacyDetectionEvent.FromJson(ContractExample.Replace(field, "")));
    }

    [Theory]
    [InlineData("laptop")]
    [InlineData("")]
    public void Unknown_detection_type_fails_validation(string type)
    {
        var e = PrivacyDetectionEvent.FromJson(ContractExample.Replace("\"phone\"", $"\"{type}\""));
        Assert.NotNull(e.Validate());
    }

    [Theory]
    [InlineData(-0.1)]
    [InlineData(1.01)]
    public void Out_of_range_confidence_fails_validation(double c)
    {
        var e = PrivacyDetectionEvent.FromJson(ContractExample.Replace("0.94", c.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        Assert.NotNull(e.Validate());
    }

    [Fact]
    public async Task Audit_records_have_exactly_the_shared_contract_fields_and_no_image_data()
    {
        await using var h = new Harness();
        await h.Detect();
        await h.Controller.RestoreAsync(RestoreReason.Manual);

        Assert.Equal(2, h.Records.Count);
        using var doc = System.Text.Json.JsonDocument.Parse(h.Records[0].ToJson());
        var keys = doc.RootElement.EnumerateObject().Select(p => p.Name).ToArray();
        Assert.Equal(["event_id", "detection_type", "confidence", "detected_at", "camera_id", "action", "reason"], keys);
        Assert.Equal("blackout_activated", h.Records[0].Action);
        Assert.Equal("restored", h.Records[1].Action);
        Assert.Equal(h.Records[0].EventId, h.Records[1].EventId);
    }

    [Fact]
    public async Task Per_frame_decisions_do_not_produce_audit_records()
    {
        await using var h = new Harness(new() { RequiredConsecutiveDetections = 3 });
        await h.Detect(confirmed: false);
        await h.Detect(confidence: 0.1);
        await h.Detect("camera", confirmed: false);
        Assert.Empty(h.Records);
    }
}
