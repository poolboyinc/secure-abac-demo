using Secure.Abac.Authorization;
using Secure.Abac.Engine;

namespace Secure.Abac.Pips;

public sealed class ActionAttributeProvider : IAttributeProvider
{
    public Task<IDictionary<string, object>> ResolveAsync(AccessRequest request, CancellationToken ct = default)
        => Task.FromResult<IDictionary<string, object>>(new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
        {
            ["action"] = request.Action.Name
        });
}