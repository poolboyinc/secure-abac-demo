namespace Secure.Abac.Policies;

public enum CombiningAlgorithm { DenyOverrides, PermitOverrides, FirstApplicable }

public sealed class PolicyRule 
{
    public string? Attribute { get; init; }        
    public string? Operator { get; init; }        
    public object? Value { get; init; }            
    public List<PolicyRule>? All { get; init; }    
    public List<PolicyRule>? Any { get; init; }    
    public bool Not { get; init; }                 
}

public sealed class Policy
{
    public string Name { get; init; } = default!;
    public Dictionary<string, object>? Target { get; init; } 
    public PolicyRule? Rules { get; init; }
    public string Effect { get; init; } = "Permit"; 
}

public sealed class PolicyBundle
{
    public int Version { get; init; } = 1;
    public string Tenant { get; set; } = "default";
    public CombiningAlgorithm Combining { get; init; } = CombiningAlgorithm.DenyOverrides;
    public List<Policy> Policies { get; init; } = new();
    public SignatureBlock? Signature { get; init; } 
}

public sealed class SignatureBlock
{
    public string Alg { get; init; } = "RS256";
    public string ValueBase64 { get; init; } = default!;
}