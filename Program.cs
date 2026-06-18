
//
// PPAP Research
// Ahmed Zamil (ahmed@esiur.com)
//

using Esiur.Data;
using Esiur.PPAP;
using Esiur.Security.Membership;
using Org.BouncyCastle.Crypto.Parameters;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;

//var start = TimeAwareLookupService._now;

//var ds = new Dataset(start, 14, "lanl-auth-dataset-1-00", "lanl-auth-dataset-1-01", 2419201);
//Lookup2.TestDataset(ds, 7, 0.5);

Console.WriteLine(DateTime.Now);

Console.WriteLine(args.Length);
//if (args.Length == 0)
//    args = new string[] { "13" };

Process.GetCurrentProcess().PriorityClass = ProcessPriorityClass.RealTime;

Shared.NodeMask = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

int[] DBSizes = [1_000_000];
int[] ParSizes = [13];// Convert.ToInt32(args[0])];// 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

Shared.MaskedIdentity = Shared.Mask(Encoding.UTF8.GetBytes($"userNotFound"), Shared.NodeMask);

Console.WriteLine(Environment.ProcessorCount + " " + RuntimeInformation.ProcessArchitecture);
//File.AppendAllText("lookup.log", Environment.ProcessorCount + " " + RuntimeInformation.ProcessArchitecture.ToString() + "\r\n");

Thread.CurrentThread.Priority = ThreadPriority.Highest;
Shared.TestIterations = 10;

//for (var i = 0; i < DBSizes.Length; i++)
//{
//    LookupTable.Init(DBSizes[i]);

//    for (var j = 0; j <= ParSizes.Length - 1; j++)
//    {
//        Shared.LookupParallelism = ParSizes[i];
//        Console.WriteLine($"Lookup {DBSizes[i]} {ParSizes[j]}");
//        var (minTime, maxTime, avgTime, a, b) = Tests.DoTest(LookupTable.Test);
//        Console.WriteLine($"Min: {minTime.TotalMilliseconds}, Max: {maxTime.TotalMilliseconds}, Time: {avgTime.TotalMilliseconds} Min:{minTime.TotalMilliseconds} Max: {maxTime.TotalMilliseconds}");
//        File.AppendAllText("lookup.log", $"Lookup S:{DBSizes[i]} P:{ParSizes[j]} E:{avgTime.TotalMilliseconds}\r\n");
//    }
//}


//HGenSWrapper.HGenS();

//Console.WriteLine("PPAP Implementation");
//Console.WriteLine("ApproxMatch");



// Test 1:
Shared.Coeffs = [40, 20, 40];
Shared.Scale = Math.Pow(2, 20);
Shared.PolyModulusDegree = 4096;

//var (sk, pk, rk, gk) = ApproxMatch.HGen();
//File.WriteAllBytes("../../../Keys/4096_40_20_40.sk", sk);
//File.WriteAllBytes("../../../Keys/4096_40_20_40.pk", pk);
//File.WriteAllBytes("../../../Keys/4096_40_20_40.rk", rk);
//File.WriteAllBytes("../../../Keys/4096_40_20_40.gk", gk);

//Tests.InitHE();
//ApproxMatch.CreateContext();
var keysDir = (args.Length > 0) ? args[0] : "../../../Keys/";


Tests.InitFromFiles($"{keysDir}4096_40_20_40.sk", $"{keysDir}4096_40_20_40.pk",
   $"{keysDir}4096_40_20_40.rk", $"{keysDir}4096_40_20_40.gk");

Console.WriteLine("CKKS " + Shared.PolyModulusDegree + " -> " + string.Join("," , Shared.Coeffs));
var (minAlice, maxAlice, aliceTime, minBob, maxBob, bobTime, totalTime) = Tests.DoTest(Tests.CKKSTimeTest);
Console.WriteLine($"Total: {totalTime.TotalMilliseconds} = Alice Min: {minAlice.TotalMilliseconds}, Max: {maxAlice.TotalMilliseconds}, Time: {aliceTime.TotalMilliseconds}, Bob Min: {minBob.TotalMilliseconds}, Max: {maxBob.TotalMilliseconds}, Time: {bobTime.TotalMilliseconds}");

//Tests.CKKTestPrint();

// Test 2:
Shared.Coeffs = [60, 40, 40, 60];
Shared.Scale = Math.Pow(2, 40);
Shared.PolyModulusDegree = 8192;
//Tests.InitHE();

// (sk, pk, rk, gk) = ApproxMatch.HGen();
//File.WriteAllBytes("../../../Keys/8192_60_40_40_60.sk", sk);
//File.WriteAllBytes("../../../Keys/8192_60_40_40_60.pk", pk);
//File.WriteAllBytes("../../../Keys/8192_60_40_40_60.rk", rk);
//File.WriteAllBytes("../../../Keys/8192_60_40_40_60.gk", gk);

//ApproxMatch.CreateContext();

Tests.InitFromFiles($"{keysDir}8192_60_40_40_60.sk", $"{keysDir}8192_60_40_40_60.pk",
    $"{keysDir}8192_60_40_40_60.rk", $"{keysDir}8192_60_40_40_60.gk");

Console.WriteLine("CKKS " + Shared.PolyModulusDegree + " -> " + string.Join(",", Shared.Coeffs));
(minAlice, maxAlice, aliceTime, minBob, maxBob, bobTime, totalTime) = Tests.DoTest(Tests.CKKSTimeTest);
Console.WriteLine($"Total: {totalTime.TotalMilliseconds} = Alice Min: {minAlice.TotalMilliseconds}, Max: {maxAlice.TotalMilliseconds}, Time: {aliceTime.TotalMilliseconds}, Bob Min: {minBob.TotalMilliseconds}, Max: {maxBob.TotalMilliseconds}, Time: {bobTime.TotalMilliseconds}");

//Tests.CKKTestPrint();

// Test 3:
Shared.Coeffs = [60, 30, 30, 30, 60];
Shared.Scale = Math.Pow(2, 30);
Shared.PolyModulusDegree = 8192;
//Tests.InitHE();

//(sk, pk, rk, gk) = ApproxMatch.HGen();
//File.WriteAllBytes("../../../Keys/8192_60_30_30_30_60.sk", sk);
//File.WriteAllBytes("../../../Keys/8192_60_30_30_30_60.pk", pk);
//File.WriteAllBytes("../../../Keys/8192_60_30_30_30_60.rk", rk);
//File.WriteAllBytes("../../../Keys/8192_60_30_30_30_60.gk", gk);
//ApproxMatch.CreateContext();


Tests.InitFromFiles($"{keysDir}8192_60_30_30_30_60.sk", $"{keysDir}8192_60_30_30_30_60.pk",
    $"{keysDir}8192_60_30_30_30_60.rk", $"{keysDir}8192_60_30_30_30_60.gk");


Console.WriteLine("CKKS " + Shared.PolyModulusDegree + " -> " + string.Join(",", Shared.Coeffs));
(minAlice, maxAlice, aliceTime, minBob, maxBob, bobTime, totalTime) = Tests.DoTest(Tests.CKKSTimeTest);
Console.WriteLine($"Total: {totalTime.TotalMilliseconds} = Alice Min: {minAlice.TotalMilliseconds}, Max: {maxAlice.TotalMilliseconds}, Time: {aliceTime.TotalMilliseconds}, Bob Min: {minBob.TotalMilliseconds}, Max: {maxBob.TotalMilliseconds}, Time: {bobTime.TotalMilliseconds}");

Tests.CKKTestPrint();

// Test 4:
Shared.Coeffs = [60, 40, 40, 40, 40, 60];
Shared.Scale = Math.Pow(2, 40);
Shared.PolyModulusDegree = 16384;
//Tests.InitHE();

//(sk, pk, rk, gk) = ApproxMatch.HGen();
//File.WriteAllBytes("../../../Keys/16384_60_40_40_40_40_60.sk", sk);
//File.WriteAllBytes("../../../Keys/16384_60_40_40_40_40_60.pk", pk);
//File.WriteAllBytes("../../../Keys/16384_60_40_40_40_40_60.rk", rk);
//File.WriteAllBytes("../../../Keys/16384_60_40_40_40_40_60.gk", gk);
//ApproxMatch.CreateContext();


////Tests.InitFromFiles($"{keysDir}16384_60_40_40_40_40_60.sk", $"{keysDir}16384_60_40_40_40_40_60.pk",
////    $"{keysDir}16384_60_40_40_40_40_60.rk", $"{keysDir}16384_60_40_40_40_40_60.gk");

Console.WriteLine("CKKS " + Shared.PolyModulusDegree + " -> " + string.Join(",", Shared.Coeffs));
(minAlice, maxAlice, aliceTime, minBob, maxBob, bobTime, totalTime) = Tests.DoTest(Tests.CKKSTimeTest);
Console.WriteLine($"Total: {totalTime.TotalMilliseconds} = Alice Min: {minAlice.TotalMilliseconds}, Max: {maxAlice.TotalMilliseconds}, Time: {aliceTime.TotalMilliseconds}, Bob Min: {minBob.TotalMilliseconds}, Max: {maxBob.TotalMilliseconds}, Time: {bobTime.TotalMilliseconds}");

//Tests.CKKTestPrint();

// Test 5:
Shared.Coeffs = [60, 50, 50, 50, 60];
Shared.Scale = Math.Pow(2, 50);
Shared.PolyModulusDegree = 16384;
//Tests.InitHE();


//(sk, pk, rk, gk) = ApproxMatch.HGen();
//File.WriteAllBytes("../../../Keys/16384_60_50_50_50_60.sk", sk);
//File.WriteAllBytes("../../../Keys/16384_60_50_50_50_60.pk", pk);
//File.WriteAllBytes("../../../Keys/16384_60_50_50_50_60.rk", rk);
//File.WriteAllBytes("../../../Keys/16384_60_50_50_50_60.gk", gk);
//ApproxMatch.CreateContext();


Tests.InitFromFiles($"{keysDir}16384_60_50_50_50_60.sk", $"{keysDir}16384_60_50_50_50_60.pk",
    $"{keysDir}16384_60_50_50_50_60.rk", $"{keysDir}16384_60_50_50_50_60.gk");


Console.WriteLine("CKKS " + Shared.PolyModulusDegree + " -> " + string.Join(",", Shared.Coeffs));
(minAlice, maxAlice, aliceTime, minBob, maxBob, bobTime, totalTime) = Tests.DoTest(Tests.CKKSTimeTest);
Console.WriteLine($"Total: {totalTime.TotalMilliseconds} = Alice Min: {minAlice.TotalMilliseconds}, Max: {maxAlice.TotalMilliseconds}, Time: {aliceTime.TotalMilliseconds}, Bob Min: {minBob.TotalMilliseconds}, Max: {maxBob.TotalMilliseconds}, Time: {bobTime.TotalMilliseconds}");

//Tests.CKKTestPrint();

// Test 6:
Shared.Coeffs = [60, 50, 50, 50, 50, 50, 50, 50, 50, 60];
Shared.Scale = Math.Pow(2, 50);
Shared.PolyModulusDegree = 32768;
//Tests.InitHE();

//(sk, pk, rk, gk) = ApproxMatch.HGen();
//File.WriteAllBytes("../../../Keys/32768_60_50x8_60.sk", sk);
//File.WriteAllBytes("../../../Keys/32768_60_50x8_60.pk", pk);
//File.WriteAllBytes("../../../Keys/32768_60_50x8_60.rk", rk);
//File.WriteAllBytes("../../../Keys/32768_60_50x8_60.gk", gk);
//ApproxMatch.CreateContext();

Tests.InitFromFiles($"{keysDir}32768_60_50x8_60.sk", $"{keysDir}32768_60_50x8_60.pk",
    $"{keysDir}32768_60_50x8_60.rk", $"{keysDir}32768_60_50x8_60.gk");


Console.WriteLine("CKKS " + Shared.PolyModulusDegree + " -> " + string.Join(",", Shared.Coeffs));
(minAlice, maxAlice, aliceTime, minBob, maxBob, bobTime, totalTime) = Tests.DoTest(Tests.CKKSTimeTest);
Console.WriteLine($"Total: {totalTime.TotalMilliseconds} = Alice Min: {minAlice.TotalMilliseconds}, Max: {maxAlice.TotalMilliseconds}, Time: {aliceTime.TotalMilliseconds}, Bob Min: {minBob.TotalMilliseconds}, Max: {maxBob.TotalMilliseconds}, Time: {bobTime.TotalMilliseconds}");

//Tests.CKKTestPrint();

return;

// Case 1
//Shared.KEM = MLKemParameters.ml_kem_1024;
//Shared.ArgonIterations = 4;
//Shared.ArgonMemory = 64 * 1024; // 64 MB

//// Case 2
//Shared.KEM = MLKemParameters.ml_kem_768;
//Shared.ArgonIterations = 3;
//Shared.ArgonMemory = 49 * 1024; // 49 MB

//// Case 3
Shared.KEM = MLKemParameters.ml_kem_512;
Shared.ArgonIterations = 2;
Shared.ArgonMemory = 32 * 1024; // 64 MB

Shared.TestIterations = 100;

Console.WriteLine("Anonymous -> Credentials");
var (min, max, time, alice, bob) = Tests.DoTest(Tests.AnonCred);
Console.WriteLine($"Min: {min.TotalMilliseconds}, Max: {max.TotalMilliseconds}, Time: {time.TotalMilliseconds}, Alice: {alice}, Bob: {bob}, Total: {alice + bob}");

Console.WriteLine("Anonymous -> HEK");
(min, max, time, alice, bob) = Tests.DoTest(Tests.AnonHEK);
Console.WriteLine($"Min: {min.TotalMilliseconds}, Max: {max.TotalMilliseconds}, Time: {time.TotalMilliseconds}, Alice: {alice}, Bob: {bob}, Total: {alice + bob}");


Console.WriteLine("Credentials -> Anonymous");
(min, max, time, alice, bob) = Tests.DoTest(Tests.CredAnon);
Console.WriteLine($"Min: {min.TotalMilliseconds}, Max: {max.TotalMilliseconds}, Time: {time.TotalMilliseconds}, Alice: {alice}, Bob: {bob}, Total: {alice + bob}");

Console.WriteLine("Credentials -> Credentials");
(min, max, time, alice, bob) = Tests.DoTest(Tests.CredCred);
Console.WriteLine($"Min: {min.TotalMilliseconds}, Max: {max.TotalMilliseconds}, Time: {time.TotalMilliseconds}, Alice: {alice}, Bob: {bob}, Total: {alice + bob}");

Console.WriteLine("Credentials -> HEK");
(min, max, time, alice, bob) = Tests.DoTest(Tests.CredHEK);
Console.WriteLine($"Min: {min.TotalMilliseconds}, Max: {max.TotalMilliseconds},Time: {time.TotalMilliseconds}, Alice: {alice}, Bob: {bob}, Total: {alice + bob}");

Console.WriteLine("HEK -> Anonymous");
(min, max, time, alice, bob) = Tests.DoTest(Tests.HEKAnon);
Console.WriteLine($"Min: {min.TotalMilliseconds}, Max: {max.TotalMilliseconds},Time: {time.TotalMilliseconds}, Alice: {alice}, Bob: {bob}, Total: {alice + bob}");

Console.WriteLine("HEK -> Credentials");
(min, max, time, alice, bob) = Tests.DoTest(Tests.HEKCred);
Console.WriteLine($"Min: {min.TotalMilliseconds}, Max: {max.TotalMilliseconds},Time: {time.TotalMilliseconds}, Alice: {alice}, Bob: {bob}, Total: {alice + bob}");

Console.WriteLine("HEK -> HEK");
(min, max, time, alice, bob) = Tests.DoTest(Tests.HEKHEK);
Console.WriteLine($"Min: {min.TotalMilliseconds}, Max: {max.TotalMilliseconds},Time: {time.TotalMilliseconds}, Alice: {alice}, Bob: {bob}, Total: {alice + bob}");
