namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>Box in input-frame pixels, top-left origin.</summary>
public readonly record struct BoundingBox(double X, double Y, double Width, double Height)
{
    public double Right => X + Width;
    public double Bottom => Y + Height;
    public double Area => Width * Height;
}
