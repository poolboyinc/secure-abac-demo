using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Secure.Abac.Authorization;
using Secure.Abac.Policies;

namespace Secure.Abac.Engine;

public sealed class PolicyDecisionPoint : IPolicyDecisionPoint
{
    private readonly IPolicyRepository _repo;
    private readonly IEnumerable<IAttributeProvider> _pips;
    private readonly IAuditSink? _audit;

    public PolicyDecisionPoint(IPolicyRepository repo, IEnumerable<IAttributeProvider> pips, IAuditSink? audit = null)
    {
        _repo = repo;
        _pips = pips;
        _audit = audit;
    }

    public async Task<Decision> EvaluateAsync(AccessRequest request, string policyName, CancellationToken ct = default)
    {
        var tenant = request.Resource.Attributes.TryGetValue("tenantId", out var t)
            ? t?.ToString() ?? "default"
            : "default";

        var bundle = await _repo.GetActiveBundleAsync(tenant, ct);
        
        var attrs = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        foreach (var pip in _pips)
        {
            var resolved = await pip.ResolveAsync(request, ct);
            foreach (var kv in resolved) attrs[kv.Key] = kv.Value;
        }

        Decision decision;
        
        var named = bundle.Policies.FirstOrDefault(p => p.Name.Equals(policyName, StringComparison.Ordinal));
        if (!string.IsNullOrWhiteSpace(policyName) && policyName != "*" && named is not null)
        {
            decision = EvaluateSinglePolicy(named, attrs);
            decision = decision with { PolicyName = named.Name };
        }
        else
        {
            decision = Combine(bundle, attrs);
            decision = decision with { PolicyName = "(bundle)" };
        }
        
        if (_audit is not null)
        {
            var rec = new AuditRecord
            {
                Ts = DateTimeOffset.UtcNow,
                Policy = decision.PolicyName ?? policyName,
                Decision = decision.Effect.ToString(),
                SubjectId = request.Subject.Id,
                Subject = new(request.Subject.Attributes, StringComparer.OrdinalIgnoreCase),
                Resource = new(request.Resource.Attributes, StringComparer.OrdinalIgnoreCase),
                Environment = new(request.Environment.Attributes, StringComparer.OrdinalIgnoreCase),
                Action = request.Action.Name,
                Reason = decision.Reason,
                Trace = decision.Trace
            };
            _ = _audit.WriteAsync(rec, ct);
        }

        return decision;
    }


    private static Decision Combine(PolicyBundle bundle, IDictionary<string, object> attrs)
    {
        var trace = new List<string>();
        var perPolicy = new List<(Policy policy, Decision decision)>();

        foreach (var p in bundle.Policies)
        {
            var d = EvaluateSinglePolicy(p, attrs);
            perPolicy.Add((p, d));
            trace.Add($"[{p.Name}] => {d.Effect} ({d.Reason})");

            if (bundle.Combining == CombiningAlgorithm.FirstApplicable && d.Effect is not DecisionEffect.NotApplicable)
            {
                return d with { Trace = trace };
            }
        }

        return bundle.Combining switch
        {
            CombiningAlgorithm.DenyOverrides => DenyOverrides(perPolicy, trace),
            CombiningAlgorithm.PermitOverrides => PermitOverrides(perPolicy, trace),
            CombiningAlgorithm.FirstApplicable => new Decision(
                DecisionEffect.NotApplicable, Reason: "No applicable policy", Trace: trace),
            _ => new Decision(DecisionEffect.NotApplicable, Reason: "Unknown combining", Trace: trace)
        };
    }

    private static Decision DenyOverrides(List<(Policy policy, Decision decision)> perPolicy, List<string> trace)
    {
        if (perPolicy.Any(x => x.decision.Effect == DecisionEffect.Deny))
            return new Decision(DecisionEffect.Deny, Reason: "DenyOverrides: at least one Deny", Trace: trace);

        if (perPolicy.Any(x => x.decision.Effect == DecisionEffect.Permit))
            return new Decision(DecisionEffect.Permit, Reason: "DenyOverrides: some Permit, no Deny", Trace: trace);

        return new Decision(DecisionEffect.NotApplicable, Reason: "DenyOverrides: none applicable", Trace: trace);
    }

    private static Decision PermitOverrides(List<(Policy policy, Decision decision)> perPolicy, List<string> trace)
    {
        if (perPolicy.Any(x => x.decision.Effect == DecisionEffect.Permit))
            return new Decision(DecisionEffect.Permit, Reason: "PermitOverrides: at least one Permit", Trace: trace);

        if (perPolicy.Any(x => x.decision.Effect == DecisionEffect.Deny))
            return new Decision(DecisionEffect.Deny, Reason: "PermitOverrides: some Deny, no Permit", Trace: trace);

        return new Decision(DecisionEffect.NotApplicable, Reason: "PermitOverrides: none applicable", Trace: trace);
    }

    private static Decision EvaluateSinglePolicy(Policy policy, IDictionary<string, object> attrs)
    {
        if (!TargetMatches(policy.Target, attrs))
        {
            return new Decision(DecisionEffect.NotApplicable, policy.Name, "Target mismatch");
        }

        var trace = new List<string>();
        var match = policy.Rules is null || EvaluateRule(policy.Rules, attrs, trace);

        if (!match)
            return new Decision(DecisionEffect.NotApplicable, policy.Name, "Rule not matched", trace);

        var effect = policy.Effect == "Permit" ? DecisionEffect.Permit : DecisionEffect.Deny;
        return new Decision(effect, policy.Name, "Rule matched", trace);
    }

    private static bool TargetMatches(Dictionary<string, object>? target, IDictionary<string, object> attrs)
    {
        if (target is null) return true;

        foreach (var kv in target)
        {
            if (!attrs.TryGetValue(kv.Key, out var actual)) return false;

            var required = AsList(kv.Value);
            var have = AsList(actual);

            if (required.Count == 0 || !required.Overlaps(have))
                return false;
        }
        return true;
    }

    private static bool EvaluateRule(PolicyRule rule, IDictionary<string, object> attrs, List<string> trace)
    {
        bool Eval(PolicyRule r)
        {
            bool res;
            if (r.All is { Count: > 0 }) res = r.All.All(Eval);
            else if (r.Any is { Count: > 0 }) res = r.Any.Any(Eval);
            else res = EvaluateAtom(r, attrs, trace);

            return r.Not ? !res : res;
        }
        return Eval(rule);
    }

private static bool EvaluateAtom(PolicyRule r, IDictionary<string, object> attrs, List<string> trace)
{
    if (string.IsNullOrWhiteSpace(r.Attribute) || string.IsNullOrWhiteSpace(r.Operator))
        return true;

    attrs.TryGetValue(r.Attribute!, out var raw);

    var op = r.Operator!.ToLowerInvariant();

    object? rhs = r.Value;

    if (rhs is JsonElement je)
    {
        rhs = je.ValueKind switch
        {
            JsonValueKind.String => je.GetString(),
            JsonValueKind.Number => je.ToString(),
            JsonValueKind.True   => "True",
            JsonValueKind.False  => "False",
            JsonValueKind.Array  => je, 
            _ => je.ToString()
        };
    }
    
    if (rhs is string s && attrs.TryGetValue(s, out var other))
        rhs = other;

    bool ok = op switch
    {
        "equals"    => EqualsTyped(raw, rhs),
        
        "contains"  => AsList(raw).Contains(ToStr(rhs)),
        "in"        => AsList(rhs).Contains(ToStr(raw)),
        
        "gt"        => TryParseDouble(raw, out var r1) && TryParseDouble(rhs, out var r2) && r1 >  r2,
        "lt"        => TryParseDouble(raw, out var r3) && TryParseDouble(rhs, out var r4) && r3 <  r4,
        "gte"       => TryParseDouble(raw, out var r5) && TryParseDouble(rhs, out var r6) && r5 >= r6,
        "lte"       => TryParseDouble(raw, out var r7) && TryParseDouble(rhs, out var r8) && r7 <= r8,
        
        "between"   => BetweenTyped(raw, rhs),

        // Strings
        "regex"     => Regex.IsMatch(ToStr(raw) ?? string.Empty, ToStr(rhs) ?? ".*"),
        "startswith"=> (ToStr(raw) ?? string.Empty).StartsWith(ToStr(rhs) ?? string.Empty, StringComparison.OrdinalIgnoreCase),
        "endswith"  => (ToStr(raw) ?? string.Empty).EndsWith(ToStr(rhs) ?? string.Empty, StringComparison.OrdinalIgnoreCase),
        
        "incidr"    => InCidr(ToStr(raw), AsList(rhs)),

        _           => false
    };

    trace.Add($"{r.Attribute} {r.Operator} {Format(rhs)} -> {(ok ? "✓" : "✗")}");
    return ok;
}


    private static string? ToStr(object? o) => o?.ToString();

    private static HashSet<string> AsList(object? o)
    {
        switch (o)
        {
            case null:
                return new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            case System.Text.Json.JsonElement je:
                return je.ValueKind switch
                {
                    System.Text.Json.JsonValueKind.Array =>
                        new HashSet<string>(je.EnumerateArray().Select(e => e.ToString()), StringComparer.OrdinalIgnoreCase),
                    _ => new HashSet<string>(new[] { je.ToString() }, StringComparer.OrdinalIgnoreCase)
                };

            case string s:
                return new HashSet<string>(
                    s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                    StringComparer.OrdinalIgnoreCase);

            case IEnumerable<string> ss:
                return new HashSet<string>(ss, StringComparer.OrdinalIgnoreCase);

            case IEnumerable<object> eo:
                return new HashSet<string>(eo.Select(x => ToStr(x) ?? string.Empty), StringComparer.OrdinalIgnoreCase);

            default:
                return new HashSet<string>(new[] { ToStr(o) ?? string.Empty }, StringComparer.OrdinalIgnoreCase);
        }
    }
    
    private static bool BetweenTyped(object? raw, object? val)
    {
        var parts = ExtractParts(val);
        if (parts.Length != 2) return false;
        
        if (TryParseTime(raw, out var t) && TryParseTime(parts[0], out var a) && TryParseTime(parts[1], out var b))
            return t >= a && t <= b;
        
        if (TryParseDouble(raw, out var dr) && TryParseDouble(parts[0], out var da) && TryParseDouble(parts[1], out var db))
            return dr >= da && dr <= db;

        return false;
    }

    private static bool InCidr(string? ip, IEnumerable<string> cidrs)
    {
        if (!IPAddress.TryParse(ip, out var addr)) return false;
        foreach (var cidr in cidrs)
        {
            var parts = cidr.Split('/');
            if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var net)) continue;
            var prefix = int.Parse(parts[1]);
            if (IsInSubnet(addr, net, prefix)) return true;
        }
        return false;
    }

    private static bool IsInSubnet(IPAddress addr, IPAddress net, int prefix)
    {
        var bytesAddr = addr.GetAddressBytes();
        var bytesNet = net.GetAddressBytes();
        if (bytesAddr.Length != bytesNet.Length) return false;
        int full = prefix / 8, rem = prefix % 8;
        for (int i = 0; i < full; i++) if (bytesAddr[i] != bytesNet[i]) return false;
        if (rem == 0) return true;
        int mask = byte.MaxValue << (8 - rem);
        return (bytesAddr[full] & mask) == (bytesNet[full] & mask);
    }

    private static string Format(object? v) => v switch
    {
        null => "null",
        IEnumerable<object> e => "[" + string.Join(",", e.Select(ToStr)) + "]",
        _ => ToStr(v) ?? "null"
    };
    
    private static bool TryParseDouble(object? o, out double d)
    {
        d = default;
        var s = ToStr(o);
        return s is not null && double.TryParse(s, NumberStyles.Float | NumberStyles.AllowThousands, CultureInfo.InvariantCulture, out d);
    }

    private static bool TryParseBool(object? o, out bool b)
    {
        b = default;
        var s = ToStr(o);
        return s is not null && bool.TryParse(s, out b);
    }

    private static bool TryParseTime(object? o, out TimeOnly t)
    {
        t = default;
        var s = ToStr(o);
        return s is not null && TimeOnly.TryParse(s, out t);
    }
    
    private static bool EqualsTyped(object? a, object? b)
    {
        if (TryParseBool(a, out var ab) && TryParseBool(b, out var bb)) return ab == bb;
        if (TryParseDouble(a, out var ad) && TryParseDouble(b, out var bd)) return Math.Abs(ad - bd) < double.Epsilon;
        return string.Equals(ToStr(a), ToStr(b), StringComparison.OrdinalIgnoreCase);
    }
    
    private static string[] ExtractParts(object? val)
    {
        return val switch
        {
            System.Text.Json.JsonElement je when je.ValueKind == System.Text.Json.JsonValueKind.Array
                => je.EnumerateArray().Select(e => e.ToString()).ToArray(),
            IEnumerable<object> eo => eo.Select(ToStr).Where(s => s is not null).Cast<string>().ToArray(),
            string s => s.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries),
            _ => ToStr(val) is string one ? new[] { one } : Array.Empty<string>()
        };
    }

}
