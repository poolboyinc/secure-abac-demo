using System.Text.Json;
using System.Text.Json.Serialization;   
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Secure.Abac.Policies;

public static class PolicyParser
{
    public static PolicyBundle FromJson(string json)
        => JsonSerializer.Deserialize<PolicyBundle>(json, new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
            Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) } 
        }) ?? throw new InvalidOperationException("Invalid policy JSON.");

    public static PolicyBundle FromYaml(string yaml)
    {
        var deserializer = new DeserializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .Build();
        return deserializer.Deserialize<PolicyBundle>(yaml)
               ?? throw new InvalidOperationException("Invalid policy YAML.");
    }
}