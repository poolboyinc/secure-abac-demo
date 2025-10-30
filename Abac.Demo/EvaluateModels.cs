using Secure.Abac.Authorization;

public sealed class EvaluateRequest
{
    public string? Tenant { get; set; } = "default";
    public string Policy { get; set; } = "*";
    
    public Dictionary<string, object>? Subject { get; set; }
    public Dictionary<string, object>? Resource { get; set; }
    public string? Action { get; set; } = "invoke";
    public Dictionary<string, object>? Environment { get; set; }
}

public sealed class EvaluateResponse
{
    public string Tenant { get; set; } = "default";
    public string Policy { get; set; } = "*";
    public Decision Decision { get; set; } = default!;
    public Dictionary<string, object> EchoSubject { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, object> EchoResource { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, object> EchoEnvironment { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string EchoAction { get; set; } = "invoke";
}