using System.Text.Json;
using Secure.Abac.Crypto;
using Secure.Abac.Engine;
using Secure.Abac.Policies;

namespace Secure.Abac.Storage;

public sealed class FilePolicyStore : IPolicyRepository
{
    private readonly string _path;
    private readonly string? _publicKeyPemPath;
    private readonly object _lock = new();
    private readonly bool _directoryMode;

    public FilePolicyStore(string path, string? publicKeyPemPath = null)
    {
        _path = path;
        _publicKeyPemPath = publicKeyPemPath;

        _directoryMode = !Path.GetFileName(_path).EndsWith(".json", StringComparison.OrdinalIgnoreCase);

        if (_directoryMode)
        {
            Directory.CreateDirectory(_path);
            var defPath = Path.Combine(_path, "policies.default.json");
            if (!File.Exists(defPath))
            {
                var empty = new PolicyBundle { Tenant = "default" };
                File.WriteAllText(defPath, JsonSerializer.Serialize(empty));
            }
        }
        else
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            if (!File.Exists(_path))
            {
                var empty = new PolicyBundle { Tenant = "default" };
                File.WriteAllText(_path, JsonSerializer.Serialize(empty));
            }
        }
    }


    public Task<PolicyBundle> GetActiveBundleAsync(string tenant, CancellationToken ct = default)
    {
        var path = ResolvePathForTenant(tenant, createIfMissing: false);

        if (!File.Exists(path) && _directoryMode)
        {
            path = ResolvePathForTenant("default", createIfMissing: false);
        }

        if (!File.Exists(path))
            throw new InvalidOperationException($"No policy bundle file found for tenant '{tenant}'.");

        var json = File.ReadAllText(path);
        var bundle = JsonSerializer.Deserialize<PolicyBundle>(json)
                     ?? throw new InvalidOperationException("Invalid policy bundle file.");

        if (!string.Equals(bundle.Tenant, tenant, StringComparison.OrdinalIgnoreCase) &&
            !(_directoryMode && string.Equals(bundle.Tenant, "default", StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException(
                $"Policy bundle tenant '{bundle.Tenant}' does not match requested tenant '{tenant}'.");
        }

        VerifyIfConfigured(bundle);

        return Task.FromResult(bundle);
    }
    
    public PolicyBundle? Get()
        => Get("default");

    public PolicyBundle? Get(string tenant)
    {
        var path = ResolvePathForTenant(tenant, createIfMissing: false);
        if (!File.Exists(path)) return null;
        var json = File.ReadAllText(path);
        return JsonSerializer.Deserialize<PolicyBundle>(json);
    }

    public void Publish(string tenant, PolicyBundle bundle)
    {
        if (string.IsNullOrWhiteSpace(bundle.Tenant))
            bundle.Tenant = tenant;

        if (!string.Equals(bundle.Tenant, tenant, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Bundle.Tenant '{bundle.Tenant}' must equal '{tenant}'.");

        var json = JsonSerializer.Serialize(bundle, new JsonSerializerOptions { WriteIndented = true });
        var path = ResolvePathForTenant(tenant, createIfMissing: true);

        lock (_lock)
        {
            File.WriteAllText(path, json);
        }
    }


    private string ResolvePathForTenant(string tenant, bool createIfMissing)
    {
        if (_directoryMode)
        {
            var file = $"policies.{tenant}.json";
            var path = Path.Combine(_path, file);
            if (createIfMissing && !File.Exists(path))
            {
                Directory.CreateDirectory(_path);
                var empty = new PolicyBundle { Tenant = tenant };
                File.WriteAllText(path, JsonSerializer.Serialize(empty));
            }
            return path;
        }

        return _path;
    }

    private void VerifyIfConfigured(PolicyBundle bundle)
    {
        if (string.IsNullOrWhiteSpace(_publicKeyPemPath)) return;

        if (bundle.Signature is null || string.IsNullOrWhiteSpace(bundle.Signature.ValueBase64))
            throw new InvalidOperationException("Policy bundle is not signed.");

        using var rsa = PolicyCrypto.LoadPublicKeyPem(_publicKeyPemPath);
        if (!PolicyCrypto.VerifyBundle(bundle, rsa, bundle.Signature.ValueBase64))
            throw new InvalidOperationException("Policy bundle signature verification FAILED.");
    }
}
