// Nikon Z6 (C3.80) Astro Firmware One-Click Patcher (Windows Native GUI + CLI Self-Test)
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Zero-Python standalone Windows application (.NET Framework 4.x built into Windows 10/11).
// Contains ZERO proprietary Nikon firmware code or resources: decodes and patches the user's
// own legally obtained official Nikon Z_6_0380.bin locally in memory after full SHA-256 check.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

namespace NikonZ6AstroPatcher
{
    internal sealed class EditSpan
    {
        public readonly int Offset;
        public readonly int ZeroBeforeLen;
        public readonly string BeforeHex;
        public readonly string AfterHex;
        public readonly bool InM24;

        public EditSpan(int offset, int zeroBeforeLen, string beforeHex, string afterHex, bool inM24)
        {
            Offset = offset;
            ZeroBeforeLen = zeroBeforeLen;
            BeforeHex = beforeHex;
            AfterHex = afterHex;
            InM24 = inM24;
        }
    }

    internal sealed class BuildResult
    {
        public string VariantKey;
        public string VariantTitle;
        public string SlotDir;
        public string KitName;
        public byte[] OutputBytes;
        public string Sha256;
        public string Crc16Hex;
        public int AppliedEdits;
    }

    internal static class PatchCore
    {
        public const int ContainerSize = 34923366;
        public const string ContainerSha256 = "ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54";

        public const int StockSize = 33502842;
        public const string StockSha256 = "1e6348d58750e67372d0a8e363932c57ee9c04d0eb8f62803bcd19812df0d25c";

        public const string M26Sha256 = "2a7faa0c0913947380065391b554a440a4e10468b757846dcb5f28c7bd8d9014";
        public const string M26Crc16 = "0xdd4d";
        public const int M26EditCount = 117;

        public const string M24Sha256 = "168dcf2ceffb2622915e06f6cf8c9f3d90a5824ea2fbb6451b28657897a89653";
        public const string M24Crc16 = "0x8799";
        public const int M24EditCount = 112;

        public const int ZeroAnchor = __CS_ZERO_ANCHOR__;
        public static readonly int[] ZeroSamples = new int[] {
            __CS_ZERO_SAMPLES__
        };

        public static readonly EditSpan[] Edits = new EditSpan[] {
            __CS_EDITS__
        };

        private static readonly ushort[] Crc16Table = InitCrc16Table();
        private static readonly uint[] Crc32Table = InitCrc32Table();

        private static ushort[] InitCrc16Table()
        {
            ushort[] t = new ushort[256];
            for (int i = 0; i < 256; i++)
            {
                int c = i << 8;
                for (int b = 0; b < 8; b++)
                {
                    c = ((c & 0x8000) != 0) ? (((c << 1) ^ 0x1021) & 0xffff) : ((c << 1) & 0xffff);
                }
                t[i] = (ushort)c;
            }
            return t;
        }

        private static uint[] InitCrc32Table()
        {
            uint[] t = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int b = 0; b < 8; b++)
                {
                    c = ((c & 1u) != 0u) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
                }
                t[i] = c;
            }
            return t;
        }

        public static string Sha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                StringBuilder sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++)
                {
                    sb.Append(hash[i].ToString("x2"));
                }
                return sb.ToString();
            }
        }

        public static ushort Crc16Xmodem(byte[] data, int length)
        {
            ushort crc = 0;
            for (int i = 0; i < length; i++)
            {
                crc = (ushort)(((crc << 8) & 0xffff) ^ Crc16Table[((crc >> 8) ^ data[i]) & 0xff]);
            }
            return crc;
        }

        public static uint Crc32(byte[] data)
        {
            uint c = 0xffffffffu;
            for (int i = 0; i < data.Length; i++)
            {
                c = Crc32Table[(c ^ data[i]) & 0xffu] ^ (c >> 8);
            }
            return c ^ 0xffffffffu;
        }

        public static byte[] HexToBytes(string hex)
        {
            int len = hex.Length >> 1;
            byte[] res = new byte[len];
            for (int i = 0; i < len; i++)
            {
                res[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            }
            return res;
        }

        private static uint ReadBeU32(byte[] buf, int off)
        {
            return ((uint)buf[off] << 24)
                 | ((uint)buf[off + 1] << 16)
                 | ((uint)buf[off + 2] << 8)
                 | (uint)buf[off + 3];
        }

        private static ushort ReadBeU16(byte[] buf, int off)
        {
            return (ushort)(((int)buf[off] << 8) | (int)buf[off + 1]);
        }

        public static byte[] DecodeStockEgModule(byte[] rawBytes)
        {
            string digest = Sha256Hex(rawBytes);
            if (rawBytes.Length == StockSize && digest == StockSha256)
            {
                if (Crc16Xmodem(rawBytes, rawBytes.Length) != 0)
                {
                    throw new InvalidDataException("Decoded eg1620_038000.bi CRC-16 check failed.");
                }
                byte[] copy = new byte[rawBytes.Length];
                Buffer.BlockCopy(rawBytes, 0, copy, 0, rawBytes.Length);
                return copy;
            }

            if (rawBytes.Length != ContainerSize || digest != ContainerSha256)
            {
                throw new InvalidDataException(string.Format(
                    "Not official Nikon Z6 C3.80 Z_6_0380.bin (got {0:N0} bytes, SHA-256 {1}...; expected {2:N0} bytes, SHA-256 {3}...)",
                    rawBytes.Length,
                    digest.Substring(0, 16),
                    ContainerSize,
                    ContainerSha256.Substring(0, 16)));
            }

            int encLen = rawBytes.Length - 32;
            byte[] encoded = new byte[encLen];
            Buffer.BlockCopy(rawBytes, 32, encoded, 0, encLen);

            byte[] cols = new byte[256];
            byte anchorByte = encoded[ZeroAnchor];
            for (int i = 0; i < 256; i++)
            {
                cols[i] = (byte)(encoded[ZeroAnchor + i] ^ anchorByte);
            }

            short[] vals = new short[512];
            for (int i = 0; i < 512; i++) vals[i] = -1;
            vals[0] = 0;

            for (int s = 0; s < ZeroSamples.Length; s++)
            {
                int off = ZeroSamples[s];
                int row = (off >> 8) & 255;
                int blk = 256 + ((off >> 16) & 255);
                int v = encoded[off] ^ cols[off & 255];
                if (vals[row] != -1)
                {
                    short rec = (short)(vals[row] ^ v);
                    if (vals[blk] != -1 && vals[blk] != rec)
                    {
                        throw new InvalidDataException("Inconsistent container mask samples.");
                    }
                    vals[blk] = rec;
                }
                else if (vals[blk] != -1)
                {
                    vals[row] = (short)(vals[blk] ^ v);
                }
                else
                {
                    throw new InvalidDataException("Disconnected mask sample ordering.");
                }
            }

            for (int i = 0; i < 512; i++)
            {
                if (vals[i] == -1) throw new InvalidDataException("Incomplete mask recovery.");
            }

            byte[] pattern = new byte[65536];
            for (int r = 0; r < 256; r++)
            {
                byte rv = (byte)vals[r];
                int baseIdx = r << 8;
                for (int c = 0; c < 256; c++)
                {
                    pattern[baseIdx + c] = (byte)(cols[c] ^ rv);
                }
            }

            byte[] body = new byte[encLen];
            Buffer.BlockCopy(encoded, 0, body, 0, 32);
            for (int start = 0; start < body.Length; start += 65536)
            {
                byte high = (byte)vals[256 + ((start >> 16) & 255)];
                int stop = Math.Min(start + 65536, body.Length);
                int low = Math.Max(start, 32);
                for (int i = low; i < stop; i++)
                {
                    body[i] = (byte)(encoded[i] ^ pattern[i - start] ^ high);
                }
            }

            uint nMods = ReadBeU32(body, 32);
            uint hdrSz = ReadBeU32(body, 36);
            uint r0 = ReadBeU32(body, 40);
            uint r1 = ReadBeU32(body, 44);
            if (nMods != 4u || hdrSz != 176u || r0 != 0u || r1 != 0u)
            {
                throw new InvalidDataException("Unexpected container inner header.");
            }

            ushort calcBodyCrc = Crc16Xmodem(body, body.Length - 16);
            ushort storedBodyCrc = ReadBeU16(body, body.Length - 16);
            if (calcBodyCrc != storedBodyCrc)
            {
                throw new InvalidDataException("Decoded container inner CRC-16 mismatch.");
            }

            uint cursor = hdrSz;
            for (int idx = 0; idx < (int)nMods; idx++)
            {
                int recOff = 48 + 32 * idx;
                StringBuilder nameSb = new StringBuilder(16);
                for (int j = 0; j < 16 && body[recOff + j] != 0; j++)
                {
                    nameSb.Append((char)body[recOff + j]);
                }
                string name = nameSb.ToString();
                uint start = ReadBeU32(body, recOff + 16);
                uint size = ReadBeU32(body, recOff + 20);
                if (start != cursor || size < 2u || start + size > (uint)(body.Length - 16))
                {
                    throw new InvalidDataException("Invalid module bounds in container.");
                }
                if (name == "eg1620_038000.bi")
                {
                    byte[] eg = new byte[size];
                    Buffer.BlockCopy(body, (int)start, eg, 0, (int)size);
                    if (Crc16Xmodem(eg, eg.Length) != 0)
                    {
                        throw new InvalidDataException("EG module CRC-16 remainder check failed.");
                    }
                    string egSha = Sha256Hex(eg);
                    if (eg.Length != StockSize || egSha != StockSha256)
                    {
                        throw new InvalidDataException("Decoded EG module SHA-256 mismatch.");
                    }
                    return eg;
                }
                cursor = start + size;
            }
            throw new InvalidDataException("Module eg1620_038000.bi not found in container.");
        }

        public static BuildResult BuildVariant(byte[] stockBytes, string variantKey)
        {
            if (stockBytes == null || stockBytes.Length != StockSize)
            {
                throw new InvalidDataException("Stock module length mismatch.");
            }

            if (variantKey == "stock")
            {
                byte[] stockCopy = new byte[stockBytes.Length];
                Buffer.BlockCopy(stockBytes, 0, stockCopy, 0, stockBytes.Length);
                ushort sCrc = Crc16Xmodem(stockCopy, stockCopy.Length - 2);
                string sSha = Sha256Hex(stockCopy);
                if (sSha != StockSha256 || Crc16Xmodem(stockCopy, stockCopy.Length) != 0)
                {
                    throw new InvalidDataException("Stock rollback module verification failed.");
                }
                BuildResult sr = new BuildResult();
                sr.VariantKey = "stock";
                sr.VariantTitle = "Stock C3.80 Rollback";
                sr.SlotDir = "02_STOCK_C380_ROLLBACK";
                sr.KitName = "Nikon-Z6-C380-Stock-Rollback";
                sr.OutputBytes = stockCopy;
                sr.Sha256 = sSha;
                sr.Crc16Hex = "0x" + sCrc.ToString("x4");
                sr.AppliedEdits = 0;
                return sr;
            }

            if (variantKey != "m26" && variantKey != "m24")
            {
                throw new ArgumentException("Unknown variant: " + variantKey);
            }

            string expectedSha = (variantKey == "m26") ? M26Sha256 : M24Sha256;
            string expectedCrc = (variantKey == "m26") ? M26Crc16 : M24Crc16;
            int expectedEdits = (variantKey == "m26") ? M26EditCount : M24EditCount;

            byte[] outBuf = new byte[stockBytes.Length];
            Buffer.BlockCopy(stockBytes, 0, outBuf, 0, stockBytes.Length);

            int applied = 0;
            int prevEnd = 0;
            List<KeyValuePair<int, byte[]>> activeBefore = new List<KeyValuePair<int, byte[]>>();

            for (int e = 0; e < Edits.Length; e++)
            {
                EditSpan row = Edits[e];
                if (variantKey == "m24" && !row.InM24) continue;

                byte[] aft = HexToBytes(row.AfterHex);
                int len = aft.Length;
                if (row.Offset < prevEnd || row.Offset + len > outBuf.Length - 2)
                {
                    throw new InvalidDataException("Patch span bounds error at " + row.Offset);
                }
                prevEnd = row.Offset + len;

                byte[] bef = (row.ZeroBeforeLen > 0) ? new byte[row.ZeroBeforeLen] : HexToBytes(row.BeforeHex);
                if (bef.Length != len)
                {
                    throw new InvalidDataException("Before/After length mismatch at " + row.Offset);
                }
                for (int i = 0; i < len; i++)
                {
                    if (stockBytes[row.Offset + i] != bef[i])
                    {
                        throw new InvalidDataException(string.Format(
                            "Stock before-byte mismatch at offset 0x{0:x}", row.Offset + i));
                    }
                }
                Buffer.BlockCopy(aft, 0, outBuf, row.Offset, len);
                activeBefore.Add(new KeyValuePair<int, byte[]>(row.Offset, bef));
                applied++;
            }

            if (applied != expectedEdits)
            {
                throw new InvalidDataException(string.Format(
                    "Applied edit count mismatch: {0} vs {1}", applied, expectedEdits));
            }

            ushort crc = Crc16Xmodem(outBuf, outBuf.Length - 2);
            outBuf[outBuf.Length - 2] = (byte)((crc >> 8) & 0xff);
            outBuf[outBuf.Length - 1] = (byte)(crc & 0xff);
            if (Crc16Xmodem(outBuf, outBuf.Length) != 0)
            {
                throw new InvalidDataException("Patched CRC-16 remainder non-zero.");
            }

            string crcHex = "0x" + crc.ToString("x4");
            if (crcHex != expectedCrc)
            {
                throw new InvalidDataException(string.Format(
                    "Patched CRC-16 mismatch: {0} != {1}", crcHex, expectedCrc));
            }

            string outSha = Sha256Hex(outBuf);
            if (outSha != expectedSha)
            {
                throw new InvalidDataException(string.Format(
                    "Patched SHA-256 mismatch: {0} != {1}", outSha, expectedSha));
            }

            // Full byte-for-byte reversibility back to Stock C3.80
            byte[] rev = new byte[outBuf.Length];
            Buffer.BlockCopy(outBuf, 0, rev, 0, outBuf.Length);
            for (int i = 0; i < activeBefore.Count; i++)
            {
                KeyValuePair<int, byte[]> kv = activeBefore[i];
                Buffer.BlockCopy(kv.Value, 0, rev, kv.Key, kv.Value.Length);
            }
            ushort revCrc = Crc16Xmodem(rev, rev.Length - 2);
            rev[rev.Length - 2] = (byte)((revCrc >> 8) & 0xff);
            rev[rev.Length - 1] = (byte)(revCrc & 0xff);
            for (int i = 0; i < stockBytes.Length; i++)
            {
                if (rev[i] != stockBytes[i])
                {
                    throw new InvalidDataException("Byte-for-byte reversal check failed at " + i);
                }
            }

            BuildResult res = new BuildResult();
            res.VariantKey = variantKey;
            res.VariantTitle = (variantKey == "m26") ? "Modified26" : "Modified24";
            res.SlotDir = (variantKey == "m26") ? "01_MODIFIED26" : "01_MODIFIED24";
            res.KitName = (variantKey == "m26")
                ? "Nikon-Z6-C380-Modified26-Astro-Firmware"
                : "Nikon-Z6-C380-Modified24-Astro-Firmware";
            res.OutputBytes = outBuf;
            res.Sha256 = outSha;
            res.Crc16Hex = crcHex;
            res.AppliedEdits = applied;
            return res;
        }

        private static void WriteLeU16(byte[] b, int o, ushort v)
        {
            b[o] = (byte)(v & 0xff);
            b[o + 1] = (byte)((v >> 8) & 0xff);
        }

        private static void WriteLeU32(byte[] b, int o, uint v)
        {
            b[o] = (byte)(v & 0xffu);
            b[o + 1] = (byte)((v >> 8) & 0xffu);
            b[o + 2] = (byte)((v >> 16) & 0xffu);
            b[o + 3] = (byte)((v >> 24) & 0xffu);
        }

        public static byte[] BuildStoreZip(IList<KeyValuePair<string, byte[]>> entries)
        {
            List<byte[]> localParts = new List<byte[]>();
            List<byte[]> centralParts = new List<byte[]>();
            uint offset = 0;
            ushort dosTime = 0;
            ushort dosDate = (ushort)(((2026 - 1980) << 9) | (11 << 5) | 25);

            for (int i = 0; i < entries.Count; i++)
            {
                byte[] nameBytes = Encoding.UTF8.GetBytes(entries[i].Key);
                byte[] data = entries[i].Value;
                uint sum = Crc32(data);

                byte[] lh = new byte[30 + nameBytes.Length];
                WriteLeU32(lh, 0, 0x04034b50u);
                WriteLeU16(lh, 4, 20);
                WriteLeU16(lh, 6, 0x0800);
                WriteLeU16(lh, 8, 0);
                WriteLeU16(lh, 10, dosTime);
                WriteLeU16(lh, 12, dosDate);
                WriteLeU32(lh, 14, sum);
                WriteLeU32(lh, 18, (uint)data.Length);
                WriteLeU32(lh, 22, (uint)data.Length);
                WriteLeU16(lh, 26, (ushort)nameBytes.Length);
                Buffer.BlockCopy(nameBytes, 0, lh, 30, nameBytes.Length);
                localParts.Add(lh);
                localParts.Add(data);

                byte[] ch = new byte[46 + nameBytes.Length];
                WriteLeU32(ch, 0, 0x02014b50u);
                WriteLeU16(ch, 4, 20);
                WriteLeU16(ch, 6, 20);
                WriteLeU16(ch, 8, 0x0800);
                WriteLeU16(ch, 10, 0);
                WriteLeU16(ch, 12, dosTime);
                WriteLeU16(ch, 14, dosDate);
                WriteLeU32(ch, 16, sum);
                WriteLeU32(ch, 20, (uint)data.Length);
                WriteLeU32(ch, 24, (uint)data.Length);
                WriteLeU16(ch, 28, (ushort)nameBytes.Length);
                WriteLeU32(ch, 42, offset);
                Buffer.BlockCopy(nameBytes, 0, ch, 46, nameBytes.Length);
                centralParts.Add(ch);

                offset += (uint)(lh.Length + data.Length);
            }

            uint centralSize = 0;
            for (int i = 0; i < centralParts.Count; i++) centralSize += (uint)centralParts[i].Length;

            byte[] eocd = new byte[22];
            WriteLeU32(eocd, 0, 0x06054b50u);
            WriteLeU16(eocd, 8, (ushort)entries.Count);
            WriteLeU16(eocd, 10, (ushort)entries.Count);
            WriteLeU32(eocd, 12, centralSize);
            WriteLeU32(eocd, 16, offset);

            byte[] total = new byte[offset + centralSize + 22u];
            int pos = 0;
            for (int i = 0; i < localParts.Count; i++)
            {
                Buffer.BlockCopy(localParts[i], 0, total, pos, localParts[i].Length);
                pos += localParts[i].Length;
            }
            for (int i = 0; i < centralParts.Count; i++)
            {
                Buffer.BlockCopy(centralParts[i], 0, total, pos, centralParts[i].Length);
                pos += centralParts[i].Length;
            }
            Buffer.BlockCopy(eocd, 0, total, pos, eocd.Length);
            return total;
        }

        public static void WriteAndVerifyFile(string path, byte[] expectedBytes, string expectedSha256)
        {
            File.WriteAllBytes(path, expectedBytes);
            byte[] readBack = File.ReadAllBytes(path);
            if (readBack.Length != expectedBytes.Length || Sha256Hex(readBack) != expectedSha256)
            {
                throw new IOException("Read-back SHA-256 verification failed for: " + path);
            }
        }
    }

    internal sealed class MainForm : Form
    {
        private bool _isZh = CultureInfoHelper.DefaultIsChinese();
        private byte[] _loadedStock;
        private string _loadedPath = "";
        private BuildResult _lastBuild;

        private Label _lblTitle;
        private Label _lblSub;
        private Button _btnLang;

        private Label _lblStep1;
        private Button _btnNikonWeb;

        private Label _lblStep2;
        private Button _btnPickFile;
        private Label _lblFileStatus;

        private Label _lblStep3;
        private ComboBox _cmbVariant;
        private Button _btnGenerateSave;
        private Button _btnWriteCard;
        private Button _btnSaveZip;
        private Button _btnSaveStock;
        private Label _lblBuildStatus;

        private Label _lblStep4;
        private Label _lblGuide;

        public MainForm()
        {
            AutoScaleMode = AutoScaleMode.Dpi;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(244, 246, 250);
            Font = new Font("Microsoft YaHei UI", 11.5f, FontStyle.Regular);
            MinimumSize = new Size(820, 760);
            Size = new Size(860, 800);
            AllowDrop = true;

            DragEnter += OnFormDragEnter;
            DragDrop += OnFormDragDrop;

            BuildLayout();
            ApplyLanguage();
            Shown += delegate { AutoScanOfficialBin(); };
        }

        private void BuildLayout()
        {
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.Padding = new Padding(22, 16, 22, 16);
            root.ColumnCount = 1;
            root.RowCount = 5;
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            // Header
            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.AutoSize = true;
            header.Margin = new Padding(0, 0, 0, 10);

            _btnLang = new Button();
            _btnLang.Text = "中文 / English";
            _btnLang.Font = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold);
            _btnLang.BackColor = Color.FromArgb(239, 246, 255);
            _btnLang.ForeColor = Color.FromArgb(29, 78, 216);
            _btnLang.FlatStyle = FlatStyle.Flat;
            _btnLang.Size = new Size(150, 38);
            _btnLang.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnLang.Location = new Point(660, 4);
            _btnLang.Click += delegate { _isZh = !_isZh; ApplyLanguage(); };

            _lblTitle = new Label();
            _lblTitle.AutoSize = true;
            _lblTitle.Font = new Font("Microsoft YaHei UI", 16.5f, FontStyle.Bold);
            _lblTitle.ForeColor = Color.FromArgb(26, 32, 44);
            _lblTitle.Location = new Point(0, 0);

            _lblSub = new Label();
            _lblSub.AutoSize = true;
            _lblSub.Font = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Regular);
            _lblSub.ForeColor = Color.FromArgb(3, 105, 161);
            _lblSub.Location = new Point(2, 36);

            header.Controls.Add(_btnLang);
            header.Controls.Add(_lblTitle);
            header.Controls.Add(_lblSub);
            header.Resize += delegate { _btnLang.Left = Math.Max(420, header.ClientSize.Width - _btnLang.Width - 4); };

            // Step 1 Card
            Panel card1 = CreateCard();
            _lblStep1 = CreateStepHeader();
            _btnNikonWeb = CreateStyledButton(Color.FromArgb(29, 78, 216), Color.White, 12f, 46);
            _btnNikonWeb.Dock = DockStyle.Top;
            _btnNikonWeb.Click += delegate
            {
                string url = _isZh
                    ? "https://downloadcenter.nikonimglib.com/zh-cn/download/fw/557.html"
                    : "https://downloadcenter.nikonimglib.com/en/download/fw/557.html";
                try { Process.Start(url); } catch (Exception ex) { MessageBox.Show(ex.Message); }
            };
            card1.Controls.Add(_btnNikonWeb);
            card1.Controls.Add(_lblStep1);

            // Step 2 Card
            Panel card2 = CreateCard();
            _lblStep2 = CreateStepHeader();
            _btnPickFile = CreateStyledButton(Color.FromArgb(241, 245, 249), Color.FromArgb(29, 78, 216), 12.5f, 50);
            _btnPickFile.Dock = DockStyle.Top;
            _btnPickFile.FlatAppearance.BorderSize = 2;
            _btnPickFile.FlatAppearance.BorderColor = Color.FromArgb(59, 130, 246);
            _btnPickFile.Click += delegate { BrowseOfficialBin(); };

            _lblFileStatus = new Label();
            _lblFileStatus.AutoSize = true;
            _lblFileStatus.MaximumSize = new Size(760, 0);
            _lblFileStatus.Font = new Font("Microsoft YaHei UI", 11f, FontStyle.Bold);
            _lblFileStatus.Padding = new Padding(4, 8, 4, 2);
            _lblFileStatus.Dock = DockStyle.Top;

            card2.Controls.Add(_lblFileStatus);
            card2.Controls.Add(_btnPickFile);
            card2.Controls.Add(_lblStep2);

            // Step 3 Card
            Panel card3 = CreateCard();
            _lblStep3 = CreateStepHeader();

            _cmbVariant = new ComboBox();
            _cmbVariant.DropDownStyle = ComboBoxStyle.DropDownList;
            _cmbVariant.Font = new Font("Microsoft YaHei UI", 11.5f, FontStyle.Regular);
            _cmbVariant.Dock = DockStyle.Top;
            _cmbVariant.Margin = new Padding(0, 4, 0, 8);

            _btnGenerateSave = CreateStyledButton(Color.FromArgb(21, 128, 61), Color.White, 14.5f, 58);
            _btnGenerateSave.Dock = DockStyle.Top;
            _btnGenerateSave.Enabled = false;
            _btnGenerateSave.Click += delegate { RunGenerateAndSaveSingle(); };

            FlowLayoutPanel subBtns = new FlowLayoutPanel();
            subBtns.Dock = DockStyle.Top;
            subBtns.AutoSize = true;
            subBtns.Padding = new Padding(0, 8, 0, 2);

            _btnWriteCard = CreateStyledButton(Color.FromArgb(29, 78, 216), Color.White, 11f, 42);
            _btnWriteCard.AutoSize = true;
            _btnWriteCard.Padding = new Padding(12, 4, 12, 4);
            _btnWriteCard.Enabled = false;
            _btnWriteCard.Click += delegate { RunWriteDirectlyToCard(); };

            _btnSaveZip = CreateStyledButton(Color.FromArgb(226, 232, 240), Color.FromArgb(15, 23, 42), 10.5f, 42);
            _btnSaveZip.AutoSize = true;
            _btnSaveZip.Padding = new Padding(12, 4, 12, 4);
            _btnSaveZip.Enabled = false;
            _btnSaveZip.Click += delegate { RunSaveZipKit(); };

            _btnSaveStock = CreateStyledButton(Color.FromArgb(226, 232, 240), Color.FromArgb(15, 23, 42), 10.5f, 42);
            _btnSaveStock.AutoSize = true;
            _btnSaveStock.Padding = new Padding(12, 4, 12, 4);
            _btnSaveStock.Enabled = false;
            _btnSaveStock.Click += delegate { RunSaveStockRollback(); };

            subBtns.Controls.Add(_btnWriteCard);
            subBtns.Controls.Add(_btnSaveZip);
            subBtns.Controls.Add(_btnSaveStock);

            _lblBuildStatus = new Label();
            _lblBuildStatus.AutoSize = true;
            _lblBuildStatus.MaximumSize = new Size(760, 0);
            _lblBuildStatus.Font = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold);
            _lblBuildStatus.ForeColor = Color.FromArgb(21, 128, 61);
            _lblBuildStatus.Padding = new Padding(4, 6, 4, 2);
            _lblBuildStatus.Dock = DockStyle.Top;

            card3.Controls.Add(_lblBuildStatus);
            card3.Controls.Add(subBtns);
            card3.Controls.Add(_btnGenerateSave);
            card3.Controls.Add( CreateSpacer(6) );
            card3.Controls.Add(_cmbVariant);
            card3.Controls.Add(_lblStep3);

            // Step 4 Card
            Panel card4 = CreateCard();
            card4.Dock = DockStyle.Fill;
            _lblStep4 = CreateStepHeader();
            _lblGuide = new Label();
            _lblGuide.AutoSize = true;
            _lblGuide.MaximumSize = new Size(760, 0);
            _lblGuide.Font = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Regular);
            _lblGuide.ForeColor = Color.FromArgb(51, 65, 85);
            _lblGuide.Dock = DockStyle.Top;

            card4.Controls.Add(_lblGuide);
            card4.Controls.Add(_lblStep4);

            root.Controls.Add(header, 0, 0);
            root.Controls.Add(card1, 0, 1);
            root.Controls.Add(card2, 0, 2);
            root.Controls.Add(card3, 0, 3);
            root.Controls.Add(card4, 0, 4);
            Controls.Add(root);
        }

        private static Panel CreateSpacer(int h)
        {
            Panel p = new Panel();
            p.Height = h;
            p.Dock = DockStyle.Top;
            return p;
        }

        private static Panel CreateCard()
        {
            Panel p = new Panel();
            p.BackColor = Color.White;
            p.Dock = DockStyle.Top;
            p.AutoSize = true;
            p.Padding = new Padding(16, 12, 16, 12);
            p.Margin = new Padding(0, 0, 0, 10);
            p.BorderStyle = BorderStyle.FixedSingle;
            return p;
        }

        private static Label CreateStepHeader()
        {
            Label l = new Label();
            l.AutoSize = true;
            l.Font = new Font("Microsoft YaHei UI", 12.5f, FontStyle.Bold);
            l.ForeColor = Color.FromArgb(15, 23, 42);
            l.Padding = new Padding(0, 0, 0, 6);
            l.Dock = DockStyle.Top;
            return l;
        }

        private static Button CreateStyledButton(Color bg, Color fg, float pt, int height)
        {
            Button b = new Button();
            b.BackColor = bg;
            b.ForeColor = fg;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.Font = new Font("Microsoft YaHei UI", pt, FontStyle.Bold);
            b.Height = height;
            b.Cursor = Cursors.Hand;
            return b;
        }

        private void ApplyLanguage()
        {
            int selIdx = Math.Max(0, _cmbVariant.SelectedIndex);
            _cmbVariant.Items.Clear();

            if (_isZh)
            {
                Text = "尼康 Z6 (C3.80) 天文增强固件一键制作工具";
                _lblTitle.Text = "尼康 Z6 (C3.80) 天文增强固件一键制作工具";
                _lblSub.Text = "🔒 无需安装 Python · 纯本机离线运行 · 不含尼康原厂固件 · 双重密码学校验";
                _lblStep1.Text = "① 第一步：如果电脑里还没有 Z_6_0380.bin（约 33.3 MB），点此去尼康官网下载";
                _btnNikonWeb.Text = "🌐 打开尼康官方下载中心下载原版 Z_6_0380.bin";
                _lblStep2.Text = "② 第二步：选择您下载的尼康原版 Z_6_0380.bin（也会自动帮您查找「下载」文件夹）";
                _btnPickFile.Text = "📂 点击选择 Z_6_0380.bin 文件（或直接把文件拖进本窗口）";
                _lblStep3.Text = "③ 第三步：一键生成天文增强刷机固件 (EG162080.BIN)";
                _cmbVariant.Items.Add("Modified26（最新正式版，强烈推荐：直通RAW + 红光夜视 + 待机保焦 + 600秒慢门）");
                _cmbVariant.Items.Add("Modified24（历史稳定版：直通RAW + 红光夜视 + 600秒慢门）");
                _btnGenerateSave.Text = "✨ 一键生成并保存刷机固件 (EG162080.BIN)";
                _btnWriteCard.Text = "💳 直接写入存储卡/读卡器根目录";
                _btnSaveZip.Text = "📦 导出完整压缩包 (.zip)";
                _btnSaveStock.Text = "↩️ 导出官方原版回退固件";
                _lblStep4.Text = "④ 第四步：如何刷进尼康 Z6 相机（超简单 4 步）";
                _lblGuide.Text =
                    "1. 把生成的 EG162080.BIN 放到相机格式化过的存储卡【最外层根目录】（不要放进子文件夹，根目录只留这 1 个 .BIN）；\r\n" +
                    "2. 给相机装上【满电电池】，插入存储卡并开机；\r\n" +
                    "3. 进入机身【设定菜单（小扳手）→ 固件版本 → 版本升级】，按提示确认；\r\n" +
                    "4. 等待约 2 分钟升级完成后关机即可！（日后随时可用「官方原版回退固件」刷回原厂状态）。";
            }
            else
            {
                Text = "Nikon Z6 (C3.80) Astro Firmware One-Click Patcher";
                _lblTitle.Text = "Nikon Z6 (C3.80) Astro Firmware One-Click Patcher";
                _lblSub.Text = "🔒 Zero Python Required · 100% Offline Local Patcher · Dual SHA-256 & CRC-16 Verified";
                _lblStep1.Text = "1. Step 1: Download official Z_6_0380.bin (~33.3 MB) from Nikon if you don't have it yet";
                _btnNikonWeb.Text = "🌐 Open Nikon Download Center (Z_6_0380.bin)";
                _lblStep2.Text = "2. Step 2: Select your official Z_6_0380.bin (auto-detected in Downloads/Desktop if present)";
                _btnPickFile.Text = "📂 Click to Select Z_6_0380.bin (or Drag & Drop into Window)";
                _lblStep3.Text = "3. Step 3: One-Click Build Astro Firmware (EG162080.BIN)";
                _cmbVariant.Items.Add("Modified26 (Recommended Latest: Direct RAW + Red Display + Standby Focus v3 + 600s)");
                _cmbVariant.Items.Add("Modified24 (Previous Release: Direct RAW + Red Display + 600s)");
                _btnGenerateSave.Text = "✨ One-Click Generate & Save Firmware (EG162080.BIN)";
                _btnWriteCard.Text = "💳 Write Directly to Memory Card Root";
                _btnSaveZip.Text = "📦 Save Full Flash Kit (.zip)";
                _btnSaveStock.Text = "↩️ Export Stock C3.80 Rollback";
                _lblStep4.Text = "4. Step 4: How to Update Your Nikon Z6 (4 Easy Steps)";
                _lblGuide.Text =
                    "1. Copy EG162080.BIN to the TOP-LEVEL ROOT of an in-camera formatted XQD / CFexpress card (keep only ONE .BIN at root);\r\n" +
                    "2. Insert a FULLY CHARGED battery and the memory card into your Z6 and turn it on;\r\n" +
                    "3. Go to Setup Menu (wrench icon) -> Firmware version -> Update and confirm;\r\n" +
                    "4. Wait ~2 minutes until complete, then power off. (Revert anytime using Stock C3.80 Rollback).";
            }

            _cmbVariant.SelectedIndex = Math.Min(selIdx, _cmbVariant.Items.Count - 1);
            if (_loadedStock == null && string.IsNullOrEmpty(_loadedPath))
            {
                _lblFileStatus.ForeColor = Color.FromArgb(100, 116, 139);
                _lblFileStatus.Text = _isZh
                    ? "提示：尚未选择文件。下载好 Z_6_0380.bin 后点上方按钮选中它即可。"
                    : "Tip: No file loaded yet. Download Z_6_0380.bin from Nikon, then select it above.";
            }
        }

        private void AutoScanOfficialBin()
        {
            if (_loadedStock != null) return;
            List<string> candidates = new List<string>();
            try
            {
                string exeDir = AppDomain.CurrentDomain.BaseDirectory;
                if (!string.IsNullOrEmpty(exeDir)) candidates.Add(Path.Combine(exeDir, "Z_6_0380.bin"));
                candidates.Add(Path.Combine(Environment.CurrentDirectory, "Z_6_0380.bin"));
                string userProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (!string.IsNullOrEmpty(userProf))
                {
                    candidates.Add(Path.Combine(Path.Combine(userProf, "Downloads"), "Z_6_0380.bin"));
                }
                string desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (!string.IsNullOrEmpty(desk))
                {
                    candidates.Add(Path.Combine(desk, "Z_6_0380.bin"));
                }
            }
            catch { }

            for (int i = 0; i < candidates.Count; i++)
            {
                string p = candidates[i];
                try
                {
                    if (File.Exists(p) && new FileInfo(p).Length == PatchCore.ContainerSize)
                    {
                        LoadAndVerifyInput(p, true);
                        if (_loadedStock != null) return;
                    }
                }
                catch { }
            }
        }

        private void BrowseOfficialBin()
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = _isZh ? "请选择尼康官方 Z_6_0380.bin 固件文件" : "Select Official Nikon Z_6_0380.bin";
                ofd.Filter = "Nikon Firmware (Z_6_0380.bin;*.bin;*.bi)|Z_6_0380.bin;*.bin;*.bi|All Files (*.*)|*.*";
                string dl = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                if (Directory.Exists(dl)) ofd.InitialDirectory = dl;
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    LoadAndVerifyInput(ofd.FileName, false);
                }
            }
        }

        private void OnFormDragEnter(object sender, DragEventArgs e)
        {
            if (e.Data != null && e.Data.GetDataPresent(DataFormats.FileDrop))
                e.Effect = DragDropEffects.Copy;
        }

        private void OnFormDragDrop(object sender, DragEventArgs e)
        {
            if (e.Data == null) return;
            string[] files = e.Data.GetData(DataFormats.FileDrop) as string[];
            if (files != null && files.Length > 0)
            {
                LoadAndVerifyInput(files[0], false);
            }
        }

        private void LoadAndVerifyInput(string filePath, bool silentAuto)
        {
            try
            {
                Cursor = Cursors.WaitCursor;
                byte[] raw = File.ReadAllBytes(filePath);
                byte[] stock = PatchCore.DecodeStockEgModule(raw);
                _loadedStock = stock;
                _loadedPath = filePath;
                _lastBuild = null;

                _lblFileStatus.ForeColor = Color.FromArgb(21, 128, 61);
                _lblFileStatus.Text = _isZh
                    ? (silentAuto
                        ? "✅ 已自动找到并核验通过尼康原版固件：" + filePath + "\r\n👉 现在只需直接点击下方绿色大按钮即可！"
                        : "✅ 官方原版 Z6 C3.80 固件 SHA-256 与模块校验通过！(" + Path.GetFileName(filePath) + ")")
                    : (silentAuto
                        ? "✅ Auto-detected & verified official Nikon Z_6_0380.bin: " + filePath
                        : "✅ Verified official Nikon Z6 C3.80 firmware! (" + Path.GetFileName(filePath) + ")");

                _btnGenerateSave.Enabled = true;
                _btnWriteCard.Enabled = true;
                _btnSaveZip.Enabled = true;
                _btnSaveStock.Enabled = true;
            }
            catch (Exception ex)
            {
                if (!silentAuto)
                {
                    _lblFileStatus.ForeColor = Color.FromArgb(220, 38, 38);
                    _lblFileStatus.Text = (_isZh ? "❌ 文件核验未通过：" : "❌ Verification failed: ") + ex.Message;
                    MessageBox.Show(this, _lblFileStatus.Text, _isZh ? "核验未通过" : "Verification Failed",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
            finally
            {
                Cursor = Cursors.Default;
            }
        }

        private BuildResult EnsureBuiltCurrentVariant()
        {
            string key = (_cmbVariant.SelectedIndex == 1) ? "m24" : "m26";
            if (_lastBuild != null && _lastBuild.VariantKey == key) return _lastBuild;
            Cursor = Cursors.WaitCursor;
            try
            {
                _lastBuild = PatchCore.BuildVariant(_loadedStock, key);
                return _lastBuild;
            }
            finally
            {
                Cursor = Cursors.Default;
            }
        }

        private void RunGenerateAndSaveSingle()
        {
            if (_loadedStock == null) return;
            try
            {
                BuildResult res = EnsureBuiltCurrentVariant();
                using (SaveFileDialog sfd = new SaveFileDialog())
                {
                    sfd.Title = _isZh
                        ? "保存生成的刷机固件 EG162080.BIN（建议保存到桌面或存储卡根目录）"
                        : "Save Patched Firmware EG162080.BIN";
                    sfd.FileName = "EG162080.BIN";
                    sfd.Filter = "Nikon Z6 Firmware Module (EG162080.BIN)|EG162080.BIN";
                    sfd.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    if (sfd.ShowDialog(this) != DialogResult.OK) return;

                    PatchCore.WriteAndVerifyFile(sfd.FileName, res.OutputBytes, res.Sha256);
                    string msg = _isZh
                        ? string.Format("🎉 {0} 天文增强固件已生成并回读校验 100% 通过！\r\n\r\n保存位置：{1}\r\nSHA-256：{2}\r\nCRC-16：{3}\r\n\r\n下一步：把该 EG162080.BIN 复制到存储卡最外层根目录即可上机升级！",
                            res.VariantTitle, sfd.FileName, res.Sha256, res.Crc16Hex)
                        : string.Format("🎉 {0} Astro Firmware generated & read-back verified 100%!\r\n\r\nSaved to: {1}\r\nSHA-256: {2}\r\nCRC-16: {3}",
                            res.VariantTitle, sfd.FileName, res.Sha256, res.Crc16Hex);
                    _lblBuildStatus.Text = (_isZh ? "✅ 已成功保存并校验：" : "✅ Saved & verified: ") + sfd.FileName;
                    MessageBox.Show(this, msg, _isZh ? "生成成功" : "Success", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RunWriteDirectlyToCard()
        {
            if (_loadedStock == null) return;
            try
            {
                BuildResult res = EnsureBuiltCurrentVariant();
                string initialDir = "";
                DriveInfo[] drives = DriveInfo.GetDrives();
                for (int i = 0; i < drives.Length; i++)
                {
                    if (drives[i].DriveType == DriveType.Removable && drives[i].IsReady)
                    {
                        initialDir = drives[i].RootDirectory.FullName;
                        break;
                    }
                }

                using (FolderBrowserDialog fbd = new FolderBrowserDialog())
                {
                    fbd.Description = _isZh
                        ? "请选择读卡器中的存储卡盘符（最外层根目录），程序将自动写入 EG162080.BIN 并校验："
                        : "Select the root drive/folder of your XQD / CFexpress memory card:";
                    if (!string.IsNullOrEmpty(initialDir)) fbd.SelectedPath = initialDir;
                    if (fbd.ShowDialog(this) != DialogResult.OK) return;

                    string target = Path.Combine(fbd.SelectedPath, "EG162080.BIN");
                    PatchCore.WriteAndVerifyFile(target, res.OutputBytes, res.Sha256);
                    string msg = _isZh
                        ? string.Format("✅ 已直接写入存储卡并完成回读 SHA-256 校验！\r\n\r\n目标文件：{0}\r\n版本：{1} ({2})\r\n\r\n现在可以安全弹出读卡器，将存储卡插入满电的尼康 Z6 进行固件升级。",
                            target, res.VariantTitle, res.Crc16Hex)
                        : string.Format("✅ Successfully wrote & verified on memory card!\r\n\r\nTarget: {0}\r\nRelease: {1} ({2})",
                            target, res.VariantTitle, res.Crc16Hex);
                    _lblBuildStatus.Text = (_isZh ? "✅ 已写入存储卡并校验：" : "✅ Written to card & verified: ") + target;
                    MessageBox.Show(this, msg, _isZh ? "写入存储卡成功" : "Card Ready", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RunSaveZipKit()
        {
            if (_loadedStock == null) return;
            try
            {
                BuildResult res = EnsureBuiltCurrentVariant();
                using (SaveFileDialog sfd = new SaveFileDialog())
                {
                    sfd.FileName = res.KitName + ".zip";
                    sfd.Filter = "ZIP Archive (*.zip)|*.zip";
                    sfd.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    if (sfd.ShowDialog(this) != DialogResult.OK) return;

                    string root = res.KitName;
                    string sums = res.Sha256 + "  " + res.SlotDir + "/EG162080.BIN\n"
                                + PatchCore.StockSha256 + "  02_STOCK_C380_ROLLBACK/EG162080.BIN\n";
                    string guide = "Nikon Z6 C3.80 Astro Firmware Flash Kit (" + res.VariantTitle + ")\r\n"
                                 + "=================================================================\r\n"
                                 + "1. Format XQD / CFexpress card in-camera.\r\n"
                                 + "2. Copy ONLY ONE EG162080.BIN (" + res.SlotDir + "/EG162080.BIN) to the card TOP-LEVEL ROOT.\r\n"
                                 + "3. Use a fully charged battery -> Setup Menu -> Firmware version -> Update.\r\n"
                                 + "4. Revert anytime using 02_STOCK_C380_ROLLBACK/EG162080.BIN.\r\n";

                    List<KeyValuePair<string, byte[]>> items = new List<KeyValuePair<string, byte[]>>();
                    items.Add(new KeyValuePair<string, byte[]>(root + "/" + res.SlotDir + "/EG162080.BIN", res.OutputBytes));
                    items.Add(new KeyValuePair<string, byte[]>(root + "/02_STOCK_C380_ROLLBACK/EG162080.BIN", _loadedStock));
                    items.Add(new KeyValuePair<string, byte[]>(root + "/FLASH_INSTRUCTIONS.txt", Encoding.UTF8.GetBytes(guide)));
                    items.Add(new KeyValuePair<string, byte[]>(root + "/SHA256SUMS.txt", Encoding.UTF8.GetBytes(sums)));

                    byte[] zipBytes = PatchCore.BuildStoreZip(items);
                    PatchCore.WriteAndVerifyFile(sfd.FileName, zipBytes, PatchCore.Sha256Hex(zipBytes));
                    _lblBuildStatus.Text = (_isZh ? "✅ 完整刷机压缩包已保存：" : "✅ Saved full kit ZIP: ") + sfd.FileName;
                    MessageBox.Show(this, _lblBuildStatus.Text, "OK", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RunSaveStockRollback()
        {
            if (_loadedStock == null) return;
            try
            {
                BuildResult stockRes = PatchCore.BuildVariant(_loadedStock, "stock");
                using (SaveFileDialog sfd = new SaveFileDialog())
                {
                    sfd.Title = _isZh ? "保存官方原版 C3.80 回退固件 (EG162080.BIN)" : "Save Official Stock C3.80 Rollback (EG162080.BIN)";
                    sfd.FileName = "EG162080.BIN";
                    sfd.Filter = "Nikon Z6 Stock Rollback (EG162080.BIN)|EG162080.BIN";
                    sfd.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    if (sfd.ShowDialog(this) != DialogResult.OK) return;

                    PatchCore.WriteAndVerifyFile(sfd.FileName, stockRes.OutputBytes, stockRes.Sha256);
                    _lblBuildStatus.Text = (_isZh ? "✅ 官方原版回退固件已保存：" : "✅ Saved Stock C3.80 rollback: ") + sfd.FileName;
                    MessageBox.Show(this, _lblBuildStatus.Text, "OK", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }

    internal static class CultureInfoHelper
    {
        public static bool DefaultIsChinese()
        {
            try
            {
                string name = System.Globalization.CultureInfo.CurrentUICulture.Name ?? "";
                return name.StartsWith("zh", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return true;
            }
        }
    }

    internal static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        public static int Main(string[] args)
        {
            if (args != null && args.Length >= 3 && args[0] == "--self-test")
            {
                return RunCliSelfTest(args[1], args[2]);
            }

            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            return 0;
        }

        private static int RunCliSelfTest(string inputBinPath, string reportJsonPath)
        {
            try
            {
                byte[] raw = File.ReadAllBytes(inputBinPath);
                byte[] stock = PatchCore.DecodeStockEgModule(raw);
                BuildResult m26 = PatchCore.BuildVariant(stock, "m26");
                BuildResult m24 = PatchCore.BuildVariant(stock, "m24");
                BuildResult stk = PatchCore.BuildVariant(stock, "stock");

                bool negRejected = false;
                try
                {
                    byte[] truncated = new byte[1024];
                    Buffer.BlockCopy(raw, 0, truncated, 0, 1024);
                    PatchCore.DecodeStockEgModule(truncated);
                }
                catch
                {
                    negRejected = true;
                }
                if (!negRejected) throw new InvalidOperationException("Negative truncated container was not rejected.");

                string json = "{\n"
                    + "  \"status\": \"PASS\",\n"
                    + "  \"stock_size\": " + stk.OutputBytes.Length + ",\n"
                    + "  \"stock_sha256\": \"" + stk.Sha256 + "\",\n"
                    + "  \"m26_sha256\": \"" + m26.Sha256 + "\",\n"
                    + "  \"m26_crc16\": \"" + m26.Crc16Hex + "\",\n"
                    + "  \"m26_edits\": " + m26.AppliedEdits + ",\n"
                    + "  \"m24_sha256\": \"" + m24.Sha256 + "\",\n"
                    + "  \"m24_crc16\": \"" + m24.Crc16Hex + "\",\n"
                    + "  \"m24_edits\": " + m24.AppliedEdits + ",\n"
                    + "  \"negative_rejected\": true\n"
                    + "}\n";
                File.WriteAllText(reportJsonPath, json, new UTF8Encoding(false));
                return 0;
            }
            catch (Exception ex)
            {
                string errJson = "{\n  \"status\": \"FAIL\",\n  \"error\": \""
                    + ex.Message.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"\n}\n";
                try { File.WriteAllText(reportJsonPath, errJson, new UTF8Encoding(false)); } catch { }
                return 1;
            }
        }
    }
}
