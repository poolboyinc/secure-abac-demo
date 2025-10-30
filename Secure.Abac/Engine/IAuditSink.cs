namespace Secure.Abac.Engine;

public sealed class AuditRecord
{
    public DateTimeOffset Ts { get; init; }
    public string Policy { get; init; } = default!;
    public string Decision { get; init; } = default!;
    public string SubjectId { get; init; } = default!;
    public Dictionary<string, object> Subject { get; init; } = new();
    public Dictionary<string, object> Resource { get; init; } = new();
    public Dictionary<string, object> Environment { get; init; } = new();
    public string Action { get; init; } = default!;
    public string? Reason { get; init; }
    public IReadOnlyList<string>? Trace { get; init; }
}

public interface IAuditSink
{
    Task WriteAsync(AuditRecord rec, CancellationToken ct = default);
}