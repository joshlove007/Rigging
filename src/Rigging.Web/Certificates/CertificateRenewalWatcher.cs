namespace Rigging.Web.Certificates;

/// <summary>Renews Rigging's HomePort certificates when they're due (<see cref="HomePortCertificates.IsDue"/>), hourly.</summary>
internal sealed partial class CertificateRenewalWatcher(HomePortCertificates certificates, TimeProvider time, ILogger<CertificateRenewalWatcher> logger)
    : BackgroundService
{
    public static readonly TimeSpan FirstRun = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(FirstRun, time, stoppingToken);
            using var timer = new PeriodicTimer(Interval, time);
            do
            {
                try
                {
                    await certificates.RunDueAsync(stoppingToken);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // Each renewal audits its own failures; this only keeps the schedule going.
                    LogFailed(e.GetType().Name);
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    [LoggerMessage(LogLevel.Warning, "The certificate renewal check failed ({Kind}); it runs again in an hour")]
    private partial void LogFailed(string kind);
}
