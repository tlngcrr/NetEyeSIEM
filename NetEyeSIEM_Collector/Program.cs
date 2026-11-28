using System;
using System.Collections.Concurrent;
using System.Data;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using PacketDotNet;
using SharpPcap;

namespace NetEyeSIEM_Collector
{
    public class NetworkLogModel
    {
        public DateTime Timestamp { get; set; }
        public string SourceIP { get; set; }
        public int? SourcePort { get; set; }
        public string DestinationIP { get; set; }
        public int? DestinationPort { get; set; }
        public string Protocol { get; set; }
        public string TCPFlags { get; set; }
        public int PacketSize { get; set; }
    }

    class Program
    {
        private static readonly string ConnectionString =
            "Server=localhost;Database=SIEM_DB;Trusted_Connection=True;TrustServerCertificate=True;";

        private static readonly ConcurrentQueue<NetworkLogModel> LogQueue = new ConcurrentQueue<NetworkLogModel>();
        private static long _totalCaptured = 0;
        private static long _totalInserted = 0;

        static async Task Main(string[] args)
        {
            Console.Title = "NetEye SIEM - Canlı Ağ Paket Yakalama ve Korelasyon Motoru";
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("=================================================================");
            Console.WriteLine("   NetEye SIEM - Ağ Trafik Toplayıcı & Korelasyon Motoru (v1.0)  ");
            Console.WriteLine("=================================================================\n");
            Console.ResetColor();

            var devices = CaptureDeviceList.Instance;
            for (int i = 0; i < devices.Count; i++)
            {
                Console.WriteLine($"[{i}] {devices[i].Description}");
            }

            Console.Write("\nDinlemek istediğiniz ağ kartının numarasını girin: ");
            if (!int.TryParse(Console.ReadLine(), out int deviceIndex) || deviceIndex < 0 || deviceIndex >= devices.Count)
                return;

            var selectedDevice = devices[deviceIndex];

            using var cts = new CancellationTokenSource();
            var dbWriterTask = Task.Run(() => BulkWriteWorkerAsync(cts.Token));
            var correlationTask = Task.Run(() => CorrelationEngineWorkerAsync(cts.Token));

            selectedDevice.OnPacketArrival += Device_OnPacketArrival;
            selectedDevice.Open(DeviceModes.Promiscuous, 1000);
            selectedDevice.StartCapture();

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"\n[AKTİF] '{selectedDevice.Description}' dinleniyor & Korelasyon Motoru devrede...");
            Console.WriteLine("Durdurmak için ENTER tuşuna basın.\n");
            Console.ResetColor();

            Console.ReadLine();

            selectedDevice.StopCapture();
            selectedDevice.Close();
            cts.Cancel();
            await Task.WhenAll(dbWriterTask, correlationTask);
        }

        private static void Device_OnPacketArrival(object sender, PacketCapture e)
        {
            var rawPacket = e.GetPacket();
            var packet = Packet.ParsePacket(rawPacket.LinkLayerType, rawPacket.Data);
            var ipPacket = packet.Extract<IPPacket>();
            if (ipPacket == null) return;

            var log = new NetworkLogModel
            {
                Timestamp = rawPacket.Timeval.Date.ToLocalTime(),
                SourceIP = ipPacket.SourceAddress.ToString(),
                DestinationIP = ipPacket.DestinationAddress.ToString(),
                Protocol = ipPacket.Protocol.ToString().ToUpper(),
                PacketSize = rawPacket.Data.Length
            };

            var tcpPacket = packet.Extract<TcpPacket>();
            if (tcpPacket != null)
            {
                log.SourcePort = tcpPacket.SourcePort;
                log.DestinationPort = tcpPacket.DestinationPort;
                log.Protocol = "TCP";

                var flags = "";
                if (tcpPacket.Synchronize) flags += "SYN ";
                if (tcpPacket.Acknowledgment) flags += "ACK ";
                if (tcpPacket.Finished) flags += "FIN ";
                if (tcpPacket.Reset) flags += "RST ";
                if (tcpPacket.Push) flags += "PSH ";
                log.TCPFlags = flags.Trim();
            }
            else
            {
                var udpPacket = packet.Extract<UdpPacket>();
                if (udpPacket != null)
                {
                    log.SourcePort = udpPacket.SourcePort;
                    log.DestinationPort = udpPacket.DestinationPort;
                    log.Protocol = (udpPacket.SourcePort == 53 || udpPacket.DestinationPort == 53) ? "DNS" : "UDP";
                }
            }

            LogQueue.Enqueue(log);
            long count = Interlocked.Increment(ref _totalCaptured);

            if (count % 20 == 0)
            {
                Console.WriteLine($"[{log.Timestamp:HH:mm:ss.fff}] {log.Protocol,-4} | {log.SourceIP}:{log.SourcePort} -> {log.DestinationIP}:{log.DestinationPort} | Flags: {log.TCPFlags,-10}");
            }
        }

        private static async Task BulkWriteWorkerAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(1000, token).ContinueWith(_ => { });
                if (LogQueue.IsEmpty) continue;

                var dt = new DataTable();
                dt.Columns.Add("Timestamp", typeof(DateTime));
                dt.Columns.Add("SourceIP", typeof(string));
                dt.Columns.Add("SourcePort", typeof(int));
                dt.Columns.Add("DestinationIP", typeof(string));
                dt.Columns.Add("DestinationPort", typeof(int));
                dt.Columns.Add("Protocol", typeof(string));
                dt.Columns.Add("TCPFlags", typeof(string));
                dt.Columns.Add("PacketSize", typeof(int));

                int batchCount = 0;
                while (LogQueue.TryDequeue(out var item) && batchCount < 5000)
                {
                    dt.Rows.Add(item.Timestamp, item.SourceIP, (object)item.SourcePort ?? DBNull.Value,
                        item.DestinationIP, (object)item.DestinationPort ?? DBNull.Value,
                        item.Protocol, (object)item.TCPFlags ?? DBNull.Value, item.PacketSize);
                    batchCount++;
                }

                if (batchCount > 0)
                {
                    using var bulkCopy = new SqlBulkCopy(ConnectionString) { DestinationTableName = "NetworkLogs" };
                    foreach (DataColumn col in dt.Columns)
                        bulkCopy.ColumnMappings.Add(col.ColumnName, col.ColumnName);

                    await bulkCopy.WriteToServerAsync(dt);
                    Interlocked.Add(ref _totalInserted, batchCount);
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine($"   >>> [SQL BULK] {batchCount} paket kaydedildi. (Toplam: {_totalInserted})");
                    Console.ResetColor();
                }
            }
        }

        // Kural Tabanlı Korelasyon Motoru (Rapor Bölüm 4.2)
        private static async Task CorrelationEngineWorkerAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(5000, token).ContinueWith(_ => { }); // Her 5 saniyede bir analiz et

                try
                {
                    using var conn = new SqlConnection(ConnectionString);
                    await conn.OpenAsync(token);

                    // Son 15 saniyede 8'den fazla farklı hedef porta TCP bağlantısı açan IP'leri tespit et
                    string query = @"
                        SELECT SourceIP, COUNT(DISTINCT DestinationPort) AS DistinctPorts
                        FROM NetworkLogs
                        WHERE Timestamp >= DATEADD(SECOND, -15, SYSDATETIME())
                          AND Protocol = 'TCP' AND DestinationPort IS NOT NULL
                        GROUP BY SourceIP
                        HAVING COUNT(DISTINCT DestinationPort) >= 8";

                    using var cmd = new SqlCommand(query, conn);
                    using var reader = await cmd.ExecuteReaderAsync(token);

                    while (await reader.ReadAsync(token))
                    {
                        string attackerIp = reader.GetString(0);
                        int portCount = reader.GetInt32(1);
                        string desc = $"Çoklu Port Erişimi / Tarama Tespiti (MITRE T1046): {attackerIp} kaynağı 15 sn içinde {portCount} farklı porta erişti.";
                        string sha256Hash = ComputeSha256($"{DateTime.Now:O}|{attackerIp}|{desc}");

                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine($"\n[KRİTİK ALARM - MITRE T1046] {desc}");
                        Console.WriteLine($"   SHA-256 Bütünlük İmzası: {sha256Hash}\n");
                        Console.ResetColor();

                        await SaveAlertAsync(attackerIp, desc, sha256Hash);
                    }
                }
                catch { /* Sorgu çakışmalarını yoksay */ }
            }
        }

        private static async Task SaveAlertAsync(string attackerIp, string description, string hash)
        {
            using var conn = new SqlConnection(ConnectionString);
            await conn.OpenAsync();
            string insertSql = @"
                INSERT INTO SecurityAlerts (RuleID, TriggeredTime, AttackerIP, TargetIP, Description, IntegrityHash)
                VALUES (1, SYSDATETIME(), @AttackerIP, 'Yerel Ağ', @Desc, @Hash)";

            using var cmd = new SqlCommand(insertSql, conn);
            cmd.Parameters.AddWithValue("@AttackerIP", attackerIp);
            cmd.Parameters.AddWithValue("@Desc", description);
            cmd.Parameters.AddWithValue("@Hash", hash);
            await cmd.ExecuteNonQueryAsync();
        }

        private static string ComputeSha256(string rawData)
        {
            using var sha256 = SHA256.Create();
            byte[] bytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(rawData));
            var builder = new StringBuilder();
            foreach (byte b in bytes) builder.Append(b.ToString("x2"));
            return builder.ToString();
        }
    }
}