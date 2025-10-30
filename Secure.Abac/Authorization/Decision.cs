namespace Secure.Abac.Authorization;

public enum DecisionEffect { Permit, Deny, NotApplicable }

public sealed record Decision(
    DecisionEffect Effect,
    string? PolicyName = null,
    string? Reason = null,
    IReadOnlyList<string>? Trace = null
);