//
// PPAP Research
// Ahmed Zamil (ahmed@esiur.com)
//

using Esiur.Data;
using Microsoft.Research.SEAL;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Esiur.PPAP
{
    internal class Tests
    {

        static byte[] AliceUsername = Encoding.UTF8.GetBytes("Alice");
        static byte[] BobUsername = Encoding.UTF8.GetBytes("Bob");
        static byte[] AlicePassword = Encoding.UTF8.GetBytes("12345678");
        static byte[] BobPassword = Encoding.UTF8.GetBytes("87654321");

        // This can be any vector such as a biometric template or a handwritten signature
        public static string HEMessage = "01234567890123456789012345678901234567890123456789";

        static byte[] SK, PK, RK, GK;
        static Ciphertext C0;


        public static void InitHE()
        {
            var context = ApproxMatch.GetContext();
            // Generate keys
            (SK, PK, RK, GK) = ApproxMatch.HGen();
            C0 = ApproxMatch.Encrypt(HEMessage, PK, context);
        }

        public static void InitFromFiles(string skFile, string pkFile, string rkFile, string gkFile)
        {
            SK = File.ReadAllBytes(skFile);
            PK = File.ReadAllBytes(pkFile);
            RK = File.ReadAllBytes(rkFile);
            GK = File.ReadAllBytes(gkFile);

            C0 = ApproxMatch.Encrypt(HEMessage, PK, ApproxMatch.GetContext());
        }

        public static (TimeSpan, int, int) Auth(Node alice, Node bob)
        {
            byte[][]? bobReply = null;

            var st = Stopwatch.StartNew();
            var aliceSize = 0;
            var bobSize = 0;

            do
            {
                var aliceReply = alice.Authenticate(bobReply);
                if (aliceReply == null)
                    break;
                bobReply = bob.Authenticate(aliceReply);

                aliceSize += aliceReply.Sum(x => x.Length);
                if (bobReply != null)
                    bobSize += bobReply.Sum(x => x.Length);
            } while (true);

            if (!alice.SK.SequenceEqual(bob.SK))
                throw new Exception("Incorrect Session Key");

            return (st.Elapsed, aliceSize, bobSize);

        }

        public static (TimeSpan, int, int) CredAnon()
        {

            // Registration nonce.
            var N = Shared.Random(16);
            var Ma = Shared.Random(32);
            var Mb = Shared.Random(32);


            var alice = new Node(AuthenticationMode.Credentials, AuthenticationMode.Anonymous, true, Ma);
            var bob = new Node(AuthenticationMode.Anonymous, AuthenticationMode.Credentials, false, Mb);

            alice.InitCredentials(AliceUsername, AlicePassword);
            var (dk, ek) = Shared.GenS(alice.Ul, alice.P, N);
            bob.Register(alice.Ul, ek, N);

            return Auth(alice, bob);

        }

        public static (TimeSpan, int, int) HEKAnon()
        {

            // Registration nonce.
            var N = Shared.Random(16);
            var Ma = Shared.Random(32);
            var Mb = Shared.Random(32);

            var alice = new Node(AuthenticationMode.HEK, AuthenticationMode.Anonymous, true, Ma);
            var bob = new Node(AuthenticationMode.Anonymous, AuthenticationMode.HEK, false, Mb);

            var (dka, eka) = Shared.Gen();

            alice.InitHEK(AliceUsername, eka, dka);

            bob.Register(alice.Ul, eka);

            byte[][]? bobReply = null;

            return Auth(alice, bob);

        }

        public static (TimeSpan, int, int) CredCred()
        {
            // Registration nonce.
            var Na = Shared.Random(16);
            var Nb = Shared.Random(16);
            var Ma = Shared.Random(32);
            var Mb = Shared.Random(32);

            var alice = new Node(AuthenticationMode.Credentials, AuthenticationMode.Credentials, true, Ma);
            var bob = new Node(AuthenticationMode.Credentials, AuthenticationMode.Credentials, false, Mb);


            alice.InitCredentials(AliceUsername, AlicePassword);
            bob.InitCredentials(BobUsername, BobPassword);

            var (dka, eka) = Shared.GenS(alice.Ul, alice.P, Na);


            bob.Register(alice.Ul, eka, Na);

            var (dkb, ekb) = Shared.GenS(bob.Ul, bob.P, Nb);
            alice.Register(bob.Ul, ekb, Nb);


            byte[][]? bobReply = null;

            return Auth(alice, bob);

        }

        public static (TimeSpan, int, int) CredHEK()
        {

            // Registration nonce.
            var Na = Shared.Random(16);
            var Ma = Shared.Random(32);
            var Mb = Shared.Random(32);

            var alice = new Node(AuthenticationMode.Credentials, AuthenticationMode.HEK, true, Ma);
            var bob = new Node(AuthenticationMode.HEK, AuthenticationMode.Credentials, false, Mb);


            alice.InitCredentials(AliceUsername, AlicePassword);

            var (dka, eka) = Shared.GenS(alice.Ul, alice.P, Na);
            bob.Register(alice.Ul, eka, Na);

            var (dkb, ekb) = Shared.Gen();
            bob.InitHEK(BobUsername, ekb, dkb);

            alice.Register(bob.Ul, ekb);


            byte[][]? bobReply = null;

            return Auth(alice, bob);

        }


        public static (TimeSpan, int, int) HEKCred()
        {

            // Registration nonce.
            var Nb = Shared.Random(16);
            var Ma = Shared.Random(32);
            var Mb = Shared.Random(32);

            var alice = new Node(AuthenticationMode.HEK, AuthenticationMode.Credentials, true, Ma);
            var bob = new Node(AuthenticationMode.Credentials, AuthenticationMode.HEK, false, Mb);

            var (dka, eka) = Shared.Gen();
            alice.InitHEK(AliceUsername, eka, dka);

            bob.InitCredentials(BobUsername, BobPassword);

            var (dkb, ekb) = Shared.GenS(bob.Ul, bob.P, Nb);

            alice.Register(bob.Ul, ekb, Nb);
            bob.Register(alice.Ul, eka);


            byte[][]? bobReply = null;

            return Auth(alice, bob);

        }



        public static (TimeSpan, int, int) HEKHEK()
        {

            // Registration nonce.
            var Na = Shared.Random(16);
            var Ma = Shared.Random(32);
            var Mb = Shared.Random(32);

            var alice = new Node(AuthenticationMode.HEK, AuthenticationMode.HEK, true, Ma);
            var bob = new Node(AuthenticationMode.HEK, AuthenticationMode.HEK, false, Mb);



            var (dka, eka) = Shared.Gen();
            alice.InitHEK(AliceUsername, eka, dka);

            bob.Register(alice.Ul, eka, Na);

            var (dkb, ekb) = Shared.Gen();
            bob.InitHEK(BobUsername, ekb, dkb);

            alice.Register(bob.Ul, ekb);


            byte[][]? bobReply = null;

            return Auth(alice, bob);

        }

        public static (TimeSpan, int, int) AnonCred()
        {

            // Registration nonce.
            var N = Shared.Random(16);
            var Ma = Shared.Random(32);
            var Mb = Shared.Random(32);


            var alice = new Node(AuthenticationMode.Anonymous, AuthenticationMode.Credentials, true, Ma);
            var bob = new Node(AuthenticationMode.Credentials, AuthenticationMode.Anonymous, false, Mb);

            bob.InitCredentials(BobUsername, BobPassword);

            var (dk, ek) = Shared.GenS(bob.Ul, bob.P, N);
            alice.Register(bob.Ul, ek, N);

            return Auth(alice, bob);

        }

        public static (TimeSpan, int, int) AnonHEK()
        {
            // Registration nonce.
            var N = Shared.Random(16);
            var Ma = Shared.Random(32);
            var Mb = Shared.Random(32);


            var alice = new Node(AuthenticationMode.Anonymous, AuthenticationMode.HEK, true, Ma);
            var bob = new Node(AuthenticationMode.HEK, AuthenticationMode.Anonymous, false, Mb);

            var (dk, ek) = Shared.Gen();

            bob.InitHEK(BobUsername, ek, dk);

            alice.Register(bob.Ul, ek, N);

            return Auth(alice, bob);

        }

        public static (TimeSpan, TimeSpan, TimeSpan, int, int) DoTest(Func<(TimeSpan, int, int)> func)
        {
            List<(TimeSpan, int, int)> list = new();

            for (var i = 0; i < Shared.TestIterations; i++)
                list.Add(func());

            //var min = list.MinBy(x => x.Item1.TotalMilliseconds);
            //var minIndex = list.IndexOf(min);

            //Console.WriteLine("Min index: " + minIndex);

            return (TimeSpan.FromMilliseconds(list.Min(x => x.Item1.TotalMilliseconds)),
                TimeSpan.FromMilliseconds(list.Max(x => x.Item1.TotalMilliseconds)),
                TimeSpan.FromMilliseconds(list.Average(x => x.Item1.TotalMilliseconds)),
                (int)list.Average(x => x.Item2),
                (int)list.Average(x => x.Item3));
        }

        public static (TimeSpan, TimeSpan, TimeSpan, TimeSpan, TimeSpan, TimeSpan, TimeSpan) DoTest(Func<(TimeSpan, TimeSpan)> func)
        {
            List<(TimeSpan, TimeSpan)> list = new();

            for (var i = 0; i < Shared.TestIterations; i++)
                list.Add(func());


            return (TimeSpan.FromMilliseconds(list.Min(x => x.Item1.TotalMilliseconds)),
                TimeSpan.FromMilliseconds(list.Max(x => x.Item1.TotalMilliseconds)),
                TimeSpan.FromMilliseconds(list.Average(x => x.Item1.TotalMilliseconds)),
               TimeSpan.FromMilliseconds(list.Min(x => x.Item2.TotalMilliseconds)),
                TimeSpan.FromMilliseconds(list.Max(x => x.Item2.TotalMilliseconds)),
                TimeSpan.FromMilliseconds(list.Average(x => x.Item2.TotalMilliseconds)),
                TimeSpan.FromMilliseconds(list.Min(x => x.Item1.TotalMilliseconds + x.Item2.TotalMilliseconds))
                );
        }


        public static (TimeSpan, TimeSpan) CKKSTimeTest()
        {
            var Rv = 0.5;

            var aliceTime = Stopwatch.StartNew();

            var aliceContext = ApproxMatch.GetContext();
            var cn = ApproxMatch.Encrypt(HEMessage, PK, aliceContext);
            aliceTime.Stop();

            var bobTime = Stopwatch.StartNew();
            var bobContext = ApproxMatch.GetContext();

            var d = ApproxMatch.Subtract(C0, cn, bobContext);

            var Dn = ApproxMatch.AddNoise(d, Rv, 5, bobContext);
            bobTime.Stop();

            aliceTime.Start();
            var dmsg = ApproxMatch.Decrypt(Dn, SK, 5, aliceContext);
            var Rp = dmsg.Average();

            if (Math.Abs(Rp - Rv) > 0.01)
                throw new Exception("Bad auth, below the threshold.");

            
            return (aliceTime.Elapsed, bobTime.Elapsed);

        }


        public static void CKKTestPrint()
        {
            var Rv = 0.5;

            var peggySize = 0;
            var victorSize = 0;

            var context = ApproxMatch.GetContext();


            var cn = ApproxMatch.Encrypt(HEMessage, PK, context);

            var ms = new MemoryStream();
            cn.Save(ms);

            peggySize += (int)ms.Length;

            var d = ApproxMatch.Subtract(C0, cn, context);

            var Dn = ApproxMatch.AddNoise(d, Rv, 5, context);


            victorSize += (int)Dn.Length;

            var dmsg = ApproxMatch.Decrypt(Dn, SK, 5, context);


            var Rp = dmsg.Average();

            peggySize += 8;

            if (Math.Abs(Rp - Rv) > 0.01)
                throw new Exception("Bad auth, below the threshold.");

            Console.WriteLine($"Rp = {Rp}\r\n DN: {Esiur.Data.DC.ToHex(Dn, 0, 20)}..{Esiur.Data.DC.ToHex(Dn, (uint)Dn.Length - 20, 20)}");
            //Console.WriteLine($"Rp = {Rp}\r\n DMSG: {DoubleToString(dmsg, 0, 20)}..{DoubleToString(dmsg, dmsg.Length - 20, 20)}");

        }

        static string DoubleToString(double[] msg, int offset, int len)

            => string.Join(" ", msg.Skip(offset).Take(len).Select(x => x.ToString()));


    }
}
