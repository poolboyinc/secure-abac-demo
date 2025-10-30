namespace Secure.Abac.Authorization;

public sealed record Subject(string Id, IReadOnlyDictionary<string, object> Attributes);
public sealed record Resource(string Type, string Id, IReadOnlyDictionary<string, object> Attributes);
public sealed record ActionVerb(string Name);
public sealed record EnvironmentContext(IReadOnlyDictionary<string, object> Attributes);

public sealed record AccessRequest(
    Subject Subject,
    Resource Resource,
    ActionVerb Action,
    EnvironmentContext Environment
);