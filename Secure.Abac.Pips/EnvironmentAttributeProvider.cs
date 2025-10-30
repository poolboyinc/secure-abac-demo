using Secure.Abac.Authorization;
using Secure.Abac.Engine;

namespace Secure.Abac.Pips;

public sealed class EnvironmentAttributeProvider : IAttributeProvider
{
    public Task<IDictionary<string, object>> ResolveAsync(AccessRequest request, CancellationToken ct = default)
    {
        var map = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
        {
            ["env.time"] = DateTimeOffset.UtcNow.ToString("HH:mm"),
        };
        foreach (var kv in request.Environment.Attributes)
            map[kv.Key] = kv.Value;

        return Task.FromResult<IDictionary<string, object>>(map);
    }
}