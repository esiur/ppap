
namespace Esiur.PPAP;

using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using static Org.BouncyCastle.Asn1.Cmp.Challenge;

/// <summary>
/// Records a successful login event for ranking purposes.
/// </summary>
public class AccessEvent
{
    public string UserId { get; set; }
    public DateTime Timestamp { get; set; }
}

/// <summary>
/// Implements the Time‑Aware Predictive Access Model (TAPM) with manual ranking updates
/// and two-phase lookup (hot list first, then naive fallback).
/// </summary>
public class TimeAwareLookupService
{
    public List<string> _userIds;
    public List<string> _randomUserIds;

    private List<AccessEvent> _events = new();
    private readonly Dictionary<string, double> _F = new();
    private readonly Dictionary<string, int[]> _H = new();
    private readonly double _lambda;
    public double _gamma;
    private readonly int _topL;

    private List<string> _coldList;
    public List<string> _predList;

    public static DateTime _now = new DateTime(2025, 7, 1);

    public TimeAwareLookupService(
        IEnumerable<string> userIds,
        double halfLifeDays,
        double gamma,
        int topL)
    {
        _userIds = userIds.ToList();
        var rand = new Random(1234);

        _randomUserIds = userIds.OrderBy(_ => rand.Next()).ToList();

        _lambda = Math.Log(2) / halfLifeDays;
        _gamma = gamma;
        _topL = topL;

        foreach (var u in _userIds)
        {
            _F[u] = 0;
            _H[u] = new int[24];
        }
    }

    /// <summary>
    /// Record a successful login event for ranking purposes.
    /// </summary>
    public void AddAccessEvent(string userId, DateTime timestamp)
    {
        //if (!_userIds.Contains(userId)) return;
        _events.Add(new AccessEvent { UserId = userId, Timestamp = timestamp });
    }

    /// <summary>
    /// Recomputes decayed‐frequency scores F_u and hourly histograms H_u,
    /// then rebuilds the top‐L predictive list.
    /// </summary>
    public void UpdateRanking(DateTime now)
    {
        //_events = _events.Distinct().ToList();

        // Reset frequency and histograms
        foreach (var u in _userIds)
        {
            _F[u] = 0;
            Array.Clear(_H[u], 0, 24);
        }
        // Accumulate decayed frequency and hourly counts
        foreach (var ev in _events)
        {
            //Console.WriteLine($"{ev.UserId} {ev.Timestamp}");
            double days = (now - ev.Timestamp).TotalDays;
            double weight = Math.Exp(-_lambda * Math.Max(days, 0));
            _F[ev.UserId] += weight;
            _H[ev.UserId][ev.Timestamp.Hour]++;
        }

        // Normalize frequency
        double maxF = _F.Values.Max();
        // Compute top-L by blended score
        var maxHist = _userIds.ToDictionary(u => u, u => _H[u].Max());
        var topUsers = _userIds
            .Select(u =>
            {
                double normF = maxF > 0 ? _F[u] / maxF : 0;
                double A = maxHist[u] > 0 ? (double)_H[u][now.Hour] / maxHist[u] : 0;
                //double phi = (1 - _gamma) * normF + _gamma * A;
                //double phi = Math.Pow(normF, 1 - _gamma) * Math.Pow(A, _gamma);
                double phi = Math.Exp((1 - _gamma) * Math.Log(normF)
                    + _gamma * Math.Log(A));

                return (u, phi);
            })
            .OrderByDescending(x => x.phi)
            .Take(_topL)
            .Select(x => x.u)
            .ToList();


        // Atomically replace hot and cold lists

        _predList = topUsers;

        var rand = new Random(1234);

        _coldList = _userIds.Except(_predList).OrderBy(_ => rand.Next()).ToList();


    }


    /// <summary>
    /// Attempts to identify the user by hashing mask ∥ userId for each candidate.
    /// Returns (matchedUser, probeCount).
    /// </summary>
    public int LookupWithCount(byte[] mask, byte[] incomingHash)
    {
        int count = 0;
        // Hot-path
        foreach (var u in _predList)
        {
            count++;
            if (HashEquals(ComputeHash(mask, u), incomingHash))
                return count;
        }
        // Cold-path
        foreach (var u in _coldList)
        {
            count++;
            if (HashEquals(ComputeHash(mask, u), incomingHash))
                return count;
        }
        return count;

    }




    /// <summary>
    /// Counts probes for a naive fallback (no hot-list).
    /// </summary>
    public int NaiveProbeCount(byte[] mask, byte[] incomingHash)
    {
        int count = 0;
        foreach (var u in _randomUserIds)
        {
            count++;
            if (HashEquals(ComputeHash(mask, u), incomingHash))
                break;
        }
        return count;
    }

    /// <summary>
    /// Computes HF(mask ∥ userId) using SHA‑256.
    /// </summary>
    public static byte[] ComputeHash(byte[] mask, string userId)
    {
        using var sha = SHA256.Create();
        var userBytes = Encoding.UTF8.GetBytes(userId);
        var buffer = new byte[mask.Length + userBytes.Length];
        Buffer.BlockCopy(mask, 0, buffer, 0, mask.Length);
        Buffer.BlockCopy(userBytes, 0, buffer, mask.Length, userBytes.Length);
        return sha.ComputeHash(buffer);
    }

    private static bool HashEquals(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++)
            if (a[i] != b[i]) return false;
        return true;
    }
}

public class Lookup2
{

    public static void TestDataset(Dataset dataSet, int D, double G)
    {
        var mask = new byte[16];
        var watchTa = new Stopwatch();
        var watchNaive = new Stopwatch();

        using var writer = new StreamWriter(@"C:\Users\ahmed\OneDrive\Desktop\PhD\My Papers\counts.csv", true);
        writer.WriteLine("Date,G,InHotList,Requests,totalNaive,timeNaive,totalTa,timeTa,Eff");

        var service = new TimeAwareLookupService(dataSet.Users, D, G, (int)(0.1 * dataSet.Users.Count));

        foreach (var item in dataSet.TrainEvents)
        {
            service.AddAccessEvent(item.Id, item.DateTime);
        }

        var currentDay = dataSet.TestStart;
        while (currentDay < dataSet.TestEnd)
        {

            for (var h = 0; h < 24; h++)
            {
                currentDay = currentDay.AddHours(1);


                var tests = dataSet.GetTestUsersByDayHour(currentDay).Take(100).ToArray();

                foreach (var g in new double[] {0.25, 0.5, 0.75})
                {
                    int totalTa = 0, totalNaive = 0;

                    service._gamma = g;
                    service.UpdateRanking(currentDay);

                    var inHotList = 0;
                    foreach (var testUser in tests)
                    {
                        RandomNumberGenerator.Create().GetBytes(mask);

                        var hash = TimeAwareLookupService.ComputeHash(mask, testUser);

                        watchTa.Restart();
                        totalTa += service.LookupWithCount(mask, hash);
                        watchTa.Stop();

                        watchNaive.Restart();
                        totalNaive += service.NaiveProbeCount(mask, hash);
                        watchNaive.Stop();

                        if (service._predList.Contains(testUser))
                            inHotList++;
                    }

                    var output = $"{currentDay},{g},{inHotList},{tests.Length},{totalNaive},{watchNaive.ElapsedMilliseconds},{totalTa},{watchTa.ElapsedMilliseconds},{1- ((double)totalTa/(double)totalNaive)}";
                    Console.WriteLine(output);
                    writer.WriteLine(output);
                }
            }

        }
    }

    public static void TestZipf(int L = 20_000, int N = 1000, double s = 1.2)
    {

        var rand = new Random(4422);

        // Generate users
        var users = Enumerable.Range(1, N).Select(i => $"User{i:D7}").ToList();

        var userRushFrac = users.ToDictionary(
            u => u,
            u => rand.NextDouble() < 0.6 // each user has 10-90% rush affinity
        );

        // Zipf exponent > 1 for heavier head (improves model advantage)

        var pmf = new double[N + 1];
        for (int k = 1; k <= N; k++) pmf[k] = 1.0 / Math.Pow(k, s);
        double sumP = pmf.Skip(1).Sum();
        for (int k = 1; k <= N; k++) pmf[k] /= sumP;
        var cdf = new double[N + 1];
        for (int k = 1; k <= N; k++) cdf[k] = cdf[k - 1] + pmf[k];

        int rushStart = 10, rushEnd = 21;

        using var writer = new StreamWriter(@"C:\Users\ahmed\OneDrive\Desktop\PhD\My Papers\probs.csv");
        writer.WriteLine("L,G,InHotListUsers,TotalUsers,totalTa,totalNaive,RequestsCount");

        foreach (var gamma in new[] { 0.0, 0.25, 0.5, 0.75, 1.0 })
        {
            var service = new TimeAwareLookupService(users, 7, gamma, L);

            // Per-user seeded events with Zipf's distribution
            for (int i = 0; i < N / 2; i++)
            {
                // pick user by Zipf
                double uz = rand.NextDouble();
                int idx = Array.BinarySearch(cdf, uz); if (idx < 0) idx = ~idx; idx = Math.Clamp(idx, 1, N);
                string user = users[idx - 1];
                // determine hour via user-specific affinity
                bool isRush = userRushFrac[user];
                int hour = isRush ? rand.Next(rushStart, rushEnd + 1) : rand.Next(0, 24);
                var ts = TimeAwareLookupService._now.Date
                             .AddDays(-rand.NextDouble() * 7)
                             .AddHours(hour)
                             .AddMinutes(rand.Next(0, 60));
                service.AddAccessEvent(user, ts);
            }

            // Per-user seeded events with Zipf's distribution
            for (int i = 0; i < N / 2; i++)
            {
                // pick user randomly
                string user = users[rand.Next(0, N - 1)];
                // determine hour via user-specific affinity
                bool isRush = userRushFrac[user];
                int hour = isRush ? rand.Next(rushStart, rushEnd + 1) : rand.Next(0, 24);
                var ts = TimeAwareLookupService._now.Date
                             .AddDays(-rand.NextDouble() * 7)
                             .AddHours(hour)
                             .AddMinutes(rand.Next(0, 60));
                service.AddAccessEvent(user, ts);
            }


            int inHotCount = 0;
            var mask = new byte[16];
            var watchTa = new Stopwatch();
            var watchNaive = new Stopwatch();
            var totalTa = 0;
            var totalNaive = 0;
            var inHotList = 0;
            var total = 0;

            var requests = 100;

            var inRushCount = 0;
            var inDaysCount = 0;

            for (int i = 0; i < requests; i++)
            {
                total++;

                var inRush = rand.NextDouble() >= 0.5;
                var inDays = rand.NextDouble() < 0.8;

                if (inRush)
                    inRushCount++;

                if (inDays)
                    inDaysCount++;

                // sample true user and lookup time
                double uz = rand.NextDouble();
                int idx = inDays ? idx = rand.Next(0, N - 1)
                                 : Array.BinarySearch(cdf, uz);
                if (idx < 0)
                {
                    idx = ~idx;
                    //idx = Math.Clamp(idx, 1, N);
                }

                string trueUser = inDays ? service._userIds[idx] : service._randomUserIds[idx];
                bool isRush = userRushFrac[trueUser];
                int hour = inRush && isRush ? rand.Next(rushStart, rushEnd + 1) : rand.Next(0, 24);
                DateTime now = TimeAwareLookupService._now.Date.AddHours(hour).AddMinutes(rand.Next(0, 60));
                service.UpdateRanking(now);

                if (service._predList.Contains(trueUser))
                    inHotList++;

                RandomNumberGenerator.Create().GetBytes(mask);

                var hash = TimeAwareLookupService.ComputeHash(mask, trueUser);

                watchTa.Start();
                totalTa += service.LookupWithCount(mask, hash);
                watchTa.Stop();

                watchNaive.Start();
                totalNaive += service.NaiveProbeCount(mask, hash);
                watchNaive.Stop();
            }

            Console.WriteLine();
            writer.WriteLine($"{L},{gamma},{inHotCount},{total},{totalTa},{totalNaive},{requests}");
            Console.WriteLine($"{L},{gamma},{inHotCount},{total},{totalTa},{totalNaive},{requests}");

            Console.WriteLine($"Gamma {gamma} L {L}");
            Console.WriteLine($"TimeAware: {totalTa} probes in {watchTa.ElapsedMilliseconds}ms");
            Console.WriteLine($"Naive:     {totalNaive} probes in {watchNaive.ElapsedMilliseconds}ms");
            Console.WriteLine($"InHotList:     {inHotList} users, Total = {total}");
            Console.WriteLine($"InRushCount:     {inRushCount} users, Total = {total}");
            Console.WriteLine($"InDaysCount:     {inDaysCount} users, Total = {total}");

        }

    }
}
