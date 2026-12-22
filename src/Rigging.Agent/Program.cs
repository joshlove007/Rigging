// The Rigging agent: the small process on each host that holds the Docker socket and the DNS and certificate
// credentials. It's a placeholder until the design in docs/design.md is agreed; it does nothing yet.
var version = typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
Console.WriteLine($"rigging-agent {version}: not implemented yet. See docs/design.md.");
return 0;
