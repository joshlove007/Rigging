using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Framing;

namespace Rigging.Tests.UiPages;

/// <summary>
/// Follows the calls in Rigging.Web's compiled code from a method, to see whether it can get to a change the server
/// checks: <c>FramedSubmit.Demand()</c>, or an agent operation that changes something.
/// </summary>
internal static class FramedReach
{
    private static readonly Assembly Web = typeof(FramedSubmits).Assembly;

    private static readonly Dictionary<short, OpCode> Codes = typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null)!).ToDictionary(c => c.Value);

    /// <summary>The calls from <paramref name="start"/> to the first change found, or null when there's none.</summary>
    public static string? Path(MethodBase start)
    {
        var seen = new HashSet<MethodBase>();
        var queue = new Queue<(MethodBase Method, string Path)>([(start, Name(start))]);
        while (queue.TryDequeue(out var next))
        {
            var (method, path) = next;
            if (!seen.Add(method))
            {
                continue;
            }

            if (method.GetCustomAttribute<StateMachineAttribute>() is { StateMachineType: { } machine })
            {
                queue.Enqueue((machine.GetMethod("MoveNext", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!, path));
            }

            foreach (var (text, called) in Body(method))
            {
                if (text is not null && AgentOps.Changes.Contains(text))
                {
                    return $"{path} -> \"{text}\"";
                }

                if (called is null || called.DeclaringType?.Assembly != Web)
                {
                    continue;
                }

                if (called.DeclaringType.Name == "FramedSubmit" && called.Name == "Demand")
                {
                    return $"{path} -> Demand";
                }

                // The one door to the agents: it checks by operation, which the text above already covers.
                if (called.DeclaringType == typeof(AgentConnections))
                {
                    continue;
                }

                foreach (var target in Targets(called))
                {
                    queue.Enqueue((target, $"{path} -> {Name(target)}"));
                }
            }
        }

        return null;
    }

    private static string Name(MethodBase method) => $"{method.DeclaringType?.Name}.{method.Name}";

    // What a call may run: the method, or for an interface or virtual one, everything in Rigging that implements it.
    private static IEnumerable<MethodBase> Targets(MethodBase called)
    {
        yield return called;
        if (called is not MethodInfo { IsVirtual: true } virtualMethod || virtualMethod.DeclaringType is not { } declared)
        {
            yield break;
        }

        foreach (var type in Web.GetTypes().Where(t => !t.IsInterface && !t.IsAbstract && t != declared && declared.IsAssignableFrom(t)))
        {
            if (declared.IsInterface)
            {
                var map = type.GetInterfaceMap(declared);
                var at = Array.FindIndex(map.InterfaceMethods, m => m.MetadataToken == virtualMethod.MetadataToken);
                if (at >= 0)
                {
                    yield return map.TargetMethods[at];
                }
            }
            else if (type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                .FirstOrDefault(m => m.GetBaseDefinition().MetadataToken == virtualMethod.GetBaseDefinition().MetadataToken) is { } found)
            {
                yield return found;
            }
        }
    }

    // The strings a method loads and the methods it calls or takes the address of (lambdas).
    private static IEnumerable<(string? Text, MethodBase? Called)> Body(MethodBase method)
    {
        if (method.GetMethodBody()?.GetILAsByteArray() is not { } il)
        {
            yield break;
        }

        var types = method.DeclaringType is { IsGenericType: true } type ? type.GetGenericArguments() : null;
        var methods = method.IsGenericMethod ? method.GetGenericArguments() : null;
        for (var at = 0; at < il.Length;)
        {
            var value = il[at] == 0xFE ? (short)(0xFE00 | il[++at]) : il[at];
            at++;
            var code = Codes[value];
            switch (code.OperandType)
            {
                case OperandType.InlineString:
                    yield return (method.Module.ResolveString(BitConverter.ToInt32(il, at)), null);
                    at += 4;
                    break;
                case OperandType.InlineMethod:
                    yield return (null, method.Module.ResolveMethod(BitConverter.ToInt32(il, at), types, methods));
                    at += 4;
                    break;
                case OperandType.InlineSwitch:
                    at += 4 + (4 * BitConverter.ToInt32(il, at));
                    break;
                case OperandType.InlineI8 or OperandType.InlineR:
                    at += 8;
                    break;
                case OperandType.InlineVar:
                    at += 2;
                    break;
                case OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar:
                    at += 1;
                    break;
                case OperandType.InlineNone:
                    break;
                default:
                    at += 4;
                    break;
            }
        }
    }
}
