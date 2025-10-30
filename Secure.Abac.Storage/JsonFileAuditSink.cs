using System.Text.Json;
using Secure.Abac.Engine;

namespace Secure.Abac.Storage;

public sealed class JsonFileAuditSink : IAuditSink
{
    private readonly string _path;
    private readonly SemaphoreSlim _gate = new(1,1);
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public JsonFileAuditSink(string path)
    {
        _path = path;
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        if (!File.Exists(_path)) File.WriteAllText(_path, "");
    }

    public async Task WriteAsync(AuditRecord rec, CancellationToken ct = default)
    {
        var json = JsonSerializer.Serialize(rec, Options) + Environment.NewLine;
        await _gate.WaitAsync(ct);
        try { await File.AppendAllTextAsync(_path, json, ct); }
        finally { _gate.Release(); }
    }
}