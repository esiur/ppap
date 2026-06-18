using Esiur.Security.Membership;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Esiur.PPAP;

public struct DCUser
{
    public int Id;
    public byte[] Identity;
}

public class LookupTable
{
    static List<byte[]> Users = new List<byte[]>();

    public static void Init(int count)
    {
        Users.Clear();
        for (var i = 0; i < count; i++)
        {
            //list.Add(new DCUser() { Id = i, Identity = Encoding.UTF8.GetBytes($"user{i}") });
            Users.Add(Encoding.UTF8.GetBytes($"user{i}"));
        }

    }

    public static (TimeSpan, int, int) Test()
    {

        Stopwatch sw = Stopwatch.StartNew();

        Parallel.ForEach(Users, new ParallelOptions { MaxDegreeOfParallelism = Shared.LookupParallelism }, user =>
        {
            if (Shared.Mask(user, Shared.NodeMask).SequenceEqual(Shared.MaskedIdentity))
            {
                // found
            }
        });

        return (sw.Elapsed, 0, 0);

        //for(var i = 0; i < Count; i++)
        //{
        //    if (Shared.Mask(Users[i], Shared.NodeMask).SequenceEqual(Shared.MaskedIdentity))
        //    {
        //        return (sw.Elapsed, 0, 0);
        //    }
        //}

        return (TimeSpan.FromDays(1), 0,0);
    }
}
