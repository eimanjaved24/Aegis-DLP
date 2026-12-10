namespace EndpointDlp.WebcamPrivacy.Capture;

/// <summary>
/// A camera found during discovery. <see cref="Id"/> is the value to use for
/// <c>preferred_camera_id</c>.
/// </summary>
/// <param name="Id">OpenCV device index.</param>
/// <param name="Name">Display name. OpenCV cannot read the friendly device name, so this is "Camera {Id}".</param>
/// <param name="NativeWidth">Default frame width reported by the camera, if known.</param>
/// <param name="NativeHeight">Default frame height reported by the camera, if known.</param>
public sealed record WebcamDeviceInfo(int Id, string Name, int? NativeWidth = null, int? NativeHeight = null);
