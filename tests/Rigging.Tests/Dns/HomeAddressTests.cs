using System.Net;
using Rigging.Agent.Dns;

namespace Rigging.Tests.Dns;

public sealed class HomeAddressTests
{
    [Fact]
    public async Task A_reading_lasts_30_seconds_of_elapsed_time_whatever_the_clock_says()
    {
        var services = new Services();
        var time = new SteppedClock();
        using var home = new HomeAddress(services, time);
        var ct = TestContext.Current.CancellationToken;

        await home.ReadAsync(ct);
        // The clock is put back an hour: the reading still ages.
        time.Now -= TimeSpan.FromHours(1);
        time.Elapsed += TimeSpan.FromSeconds(29);
        await home.ReadAsync(ct);
        Assert.Equal(3, services.Asked);

        time.Elapsed += TimeSpan.FromSeconds(2);
        await home.ReadAsync(ct);
        Assert.Equal(6, services.Asked);
    }

    private sealed class SteppedClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

        public TimeSpan Elapsed { get; set; }

        public override DateTimeOffset GetUtcNow() => Now;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Elapsed.Ticks;
    }

    private sealed class Services : HttpMessageHandler
    {
        private int _asked;

        public int Asked => _asked;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _asked);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }
    }
}
