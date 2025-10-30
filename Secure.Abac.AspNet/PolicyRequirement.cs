using Microsoft.AspNetCore.Authorization;

namespace Secure.Abac.AspNet;

public sealed class PolicyRequirement : IAuthorizationRequirement
{
    public string PolicyName { get; }
    public PolicyRequirement(string policyName) => PolicyName = policyName;
}