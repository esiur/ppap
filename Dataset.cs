using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Esiur.PPAP
{
    public class DTEvent
    {
        public string Id;
        public string PC;
        public DateTime DateTime;
    }

    public class Dataset
    {
        public DateTime Start { get; set; }
        public DateTime TestStart { get; set; }
        public DateTime TestEnd { get; set; }

        public List<string> Users { get; set; } = new();
        public List<DTEvent> TestEvents { get; set; } = new();
        public List<DTEvent> TrainEvents { get; set; } = new();

        public Dictionary<string, string> UserNode = new();

        public string[] GetTestUsersByDayHour(DateTime date)
        {
            return TestEvents
                .Where(x => x.DateTime.Hour == date.Hour
                && x.DateTime.Day == date.Day
                && x.DateTime.Month == date.Month)
                .Select(x => x.Id)
                .Distinct()
                .ToArray();
        }

        public Dataset(DateTime start, double days, string trainFile, string testFile, int testOffset = 2419201)
        {

            Start = start;
            TestStart = start;
            //var lines = File.ReadAllLines(filename);

            var totalLines = 0;

            var sr = new System.IO.StreamReader(trainFile);

            string line;

            while ((line = sr.ReadLine()) != null)
            {
                totalLines++;

                var sc = line.Split(",");
                var secs = Convert.ToInt32(sc[0]);

                if (secs > (days * 86_400))
                    break;

                // filter user access on other nodes
                if (UserNode.ContainsKey(sc[1]))
                {
                    if (UserNode[sc[1]] != sc[2])
                        continue;
                }
                else
                {
                    Users.Add(sc[1]);
                    UserNode.Add(sc[1], sc[2]);
                }

                TrainEvents.Add(new DTEvent() { DateTime = start.AddSeconds(secs), Id = sc[1], PC = sc[2] });

            }

            Console.WriteLine("Train data loaded.");
            sr.Close();

            sr = new System.IO.StreamReader(testFile);

            while ((line = sr.ReadLine()) != null)
            {
                var sc = line.Split(",");
                var secs = Convert.ToInt32(sc[0]) - testOffset;

                if (secs > (days * 86_400))
                {
                    TestEnd = start.AddSeconds(secs);
                    break;
                }


                if (!UserNode.ContainsKey(sc[1]))
                    continue;

                if (UserNode[sc[1]] != sc[2])
                    continue;

                TestEvents.Add(new DTEvent() { DateTime = start.AddSeconds(secs), Id = sc[1], PC = sc[2] });
            }

            TestEnd = TestEvents.Last().DateTime;

            Console.WriteLine("Test data loaded.");
        }
    }
}
