import { useState, useMemo } from "react";
import {
  PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  AreaChart, Area, Legend,
} from "recharts";
import { Upload } from "lucide-react";

const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";
const COLORS = ["#3b82f6","#10b981","#f59e0b","#ef4444","#8b5cf6","#06b6d4","#ec4899","#84cc16"];

function fmt(n: any) { if (n == null || isNaN(n)) return "—"; return Number(n).toLocaleString(); }
function fmtBytes(n: any) {
  if (n == null || isNaN(n)) return "—";
  const u = ["B","KB","MB","GB"]; let i = 0; let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${u[i]}`;
}

async function readErrorDetail(res: Response): Promise<string> {
  const text = await res.text();
  if (!text) return `HTTP ${res.status}`;
  try {
    const data = JSON.parse(text);
    if (typeof data?.detail === "string") return data.detail;
    if (data?.detail) return JSON.stringify(data.detail);
  } catch {
    // not JSON
  }
  return text;
}

export default function App() {
  const [file, setFile] = useState<File | null>(null);
  const [status, setStatus] = useState("IDLE");
  const [aid, setAid] = useState("");
  const [report, setReport] = useState<any>(null);
  const [err, setErr] = useState("");
  const [tab, setTab] = useState("overview");

  const analyze = async () => {
    if (!file) return;
    setStatus("UPLOADING"); setErr(""); setReport(null);
    const fd = new FormData(); fd.append("file", file);
    try {
      const r = await fetch(`${API}/api/analyses`, { method: "POST", body: fd });
      if (!r.ok) throw new Error(`Upload failed (${r.status}): ${await readErrorDetail(r)}`);
      const j = await r.json();
      setAid(j.id);
      setStatus("ANALYZING");
      const deadline = Date.now() + 620_000;
      let done = false;

      while (!done) {
        if (Date.now() >= deadline) {
          throw new Error("Analysis timed out while waiting for the backend.");
        }

        await new Promise(res => setTimeout(res, 1000));

        const statusResponse = await fetch(`${API}/api/analyses/${j.id}`);
        if (!statusResponse.ok) {
          throw new Error(`Status request failed (${statusResponse.status}): ${await readErrorDetail(statusResponse)}`);
        }

        const s = await statusResponse.json();

        if (s.status === "COMPLETED") {
          done = true;
        } else if (s.status === "FAILED") {
          throw new Error(s.error || "Analysis failed (no error detail returned by backend).");
        }
      }

      const reportResponse = await fetch(`${API}/api/analyses/${j.id}/report`);
      if (!reportResponse.ok) {
        throw new Error(`Report request failed (${reportResponse.status}): ${await readErrorDetail(reportResponse)}`);
      }

      const rep = await reportResponse.json();
      setReport(rep);
      setStatus("COMPLETED");
    } catch (e: any) {
      const msg = e?.message || String(e);
      console.error("Analysis error:", e);
      if (msg === "Failed to fetch" || msg.includes("NetworkError")) {
        setErr(`Cannot reach backend API at ${API || window.location.origin}. Make sure the backend is running and CORS/API URL are configured. (${msg})`);
      } else {
        setErr(msg);
      }
      setStatus("FAILED");
    }
  };

  const tabs = ["overview","traffic","applications","dns","quic","unknown","devices","discovery","timeline","security","flows"];

  const Kpi = ({ label, value, fmtFn = fmt }: any) => (
    <div className="bg-gray-900 border border-gray-800 rounded p-3">
      <div className="text-xs text-gray-400">{label}</div>
      <div className="text-xl font-bold">{fmtFn(value)}</div>
    </div>
  );

  const Card = ({ title, children }: any) => (
    <div className="min-w-0 bg-gray-900 border border-gray-800 rounded p-4">
      <h3 className="text-sm font-semibold mb-3 text-gray-300">{title}</h3>
      {children}
    </div>
  );

  const Table = ({ cols, rows, pageSize = 15 }: any) => {
    const [page, setPage] = useState(0);
    const [q, setQ] = useState("");
    const filtered = useMemo(() => rows.filter((r: any) => JSON.stringify(r).toLowerCase().includes(q.toLowerCase())), [rows, q]);
    const pages = Math.ceil(filtered.length / pageSize);
    const slice = filtered.slice(page * pageSize, (page + 1) * pageSize);
    return (
      <div>
        <input className="mb-2 px-2 py-2 bg-gray-800 border border-gray-700 rounded text-sm w-full sm:w-64 max-w-full" placeholder="Search..." value={q} onChange={e => { setQ(e.target.value); setPage(0); }} />
        <div className="overflow-auto max-h-96">
          <table className="w-full min-w-max text-sm">
            <thead className="bg-gray-800 sticky top-0">
              <tr>{cols.map((c: any) => <th key={c.key} className="text-left p-2">{c.label}</th>)}</tr>
            </thead>
            <tbody>
              {slice.map((r: any, i: number) => (
                <tr key={i} className="border-t border-gray-800">
                  {cols.map((c: any) => <td key={c.key} className="p-2">{c.render ? c.render(r[c.key], r) : String(r[c.key] ?? "—")}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {pages > 1 && (
          <div className="flex gap-2 mt-2 text-sm">
            <button onClick={() => setPage(Math.max(0, page - 1))} className="px-2 py-1 bg-gray-800 rounded">Prev</button>
            <span className="py-1">{page + 1}/{pages}</span>
            <button onClick={() => setPage(Math.min(pages - 1, page + 1))} className="px-2 py-1 bg-gray-800 rounded">Next</button>
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="min-h-screen flex flex-col">
      <header className="bg-gray-900 border-b border-gray-800 px-3 sm:px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-base sm:text-lg font-bold">DPI Network Intelligence</h1>
        {report && (
          <div className="flex flex-wrap gap-2">
            <a href={`${API}/api/analyses/${aid}/download?format=md`} className="text-sm px-3 py-1 bg-gray-800 rounded hover:bg-gray-700">Download MD</a>
            <a href={`${API}/api/analyses/${aid}/download?format=json`} className="text-sm px-3 py-1 bg-gray-800 rounded hover:bg-gray-700">Download JSON</a>
          </div>
        )}
      </header>

      <div className="flex flex-1 min-h-0">
        <aside className="w-36 sm:w-48 shrink-0 self-start sticky top-0 max-h-[calc(100vh-56px)] overflow-y-auto overscroll-contain bg-gray-900 border-r border-gray-800 p-1 sm:p-2 space-y-1">
          {tabs.map(t => (
            <button key={t} onClick={() => setTab(t)}
              className={`w-full min-w-0 break-words text-left px-2 sm:px-3 py-2 rounded text-xs sm:text-sm ${tab === t ? "bg-blue-600" : "hover:bg-gray-800"}`}>
              {t.charAt(0).toUpperCase() + t.slice(1)}
            </button>
          ))}
        </aside>

        <main className="min-w-0 flex-1 p-2 sm:p-4 overflow-x-auto">
          {/* Upload */}
          <div className="bg-gray-900 border border-gray-800 rounded p-4 mb-4">
            <div className="flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-center gap-3">
              <label className="w-full sm:w-auto flex items-center justify-center gap-2 px-3 py-3 sm:py-2 bg-gray-800 rounded cursor-pointer hover:bg-gray-700">
                <Upload size={16} /> Choose PCAP
                <input type="file" accept=".pcap,.pcapng" className="hidden" onChange={e => setFile(e.target.files?.[0] || null)} />
              </label>
              {file && <span className="min-w-0 break-all text-sm">{file.name} ({file.size} bytes)</span>}
              <button onClick={analyze} disabled={!file || status === "UPLOADING" || status === "ANALYZING"}
                className="w-full sm:w-auto px-4 py-3 sm:py-2 bg-blue-600 rounded disabled:opacity-50">
                {status === "ANALYZING" ? "Analyzing..." : "Analyze PCAP"}
              </button>
            </div>
            {err && <div className="text-red-400 mt-2 text-sm whitespace-pre-wrap break-words">{err}</div>}
          </div>

          {!report && status !== "FAILED" && (
            <div className="text-gray-400">Upload a PCAP and click Analyze.</div>
          )}

          {report && (
            <>
              {tab === "overview" && (
                <div>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
                    <Kpi label="Packets" value={report.packets} />
                    <Kpi label="Captured Bytes" value={report.captured_bytes} fmtFn={fmtBytes} />
                    <Kpi label="Unique IPs" value={report.unique_ips} />
                    <Kpi label="Flows" value={report.flows} />
                    <Kpi label="TCP" value={report.tcp_packets} />
                    <Kpi label="UDP" value={report.udp_packets} />
                    <Kpi label="DNS" value={report.dns_packets} />
                    <Kpi label="TLS" value={report.tls_packets} />
                    <Kpi label="QUIC" value={report.quic_packets} />
                    <Kpi label="Unknown Pkts" value={report.unknown_packets} />
                    <Kpi label="Unknown Bytes" value={report.unknown_bytes} fmtFn={fmtBytes} />
                    <Kpi label="Original Bytes" value={report.original_bytes} fmtFn={fmtBytes} />
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <Card title="Protocol Distribution">
                      <ResponsiveContainer width="100%" height={240}>
                        <PieChart>
                          <Pie data={[{ name: "TCP", value: report.tcp_packets }, { name: "UDP", value: report.udp_packets }]} dataKey="value" nameKey="name" outerRadius={80} label>
                            <Cell fill="#3b82f6" /><Cell fill="#10b981" />
                          </Pie>
                          <Tooltip />
                        </PieChart>
                      </ResponsiveContainer>
                    </Card>
                    <Card title="Top IPs">
                      <ResponsiveContainer width="100%" height={240}>
                        <BarChart data={(report.top_ips || []).slice(0, 10)} layout="vertical">
                          <XAxis type="number" />
                          <YAxis type="category" dataKey="ip" width={120} tick={{ fontSize: 10 }} />
                          <Tooltip />
                          <Bar dataKey="packets" fill="#3b82f6" />
                        </BarChart>
                      </ResponsiveContainer>
                    </Card>
                  </div>
                </div>
              )}

              {tab === "traffic" && (
                <div className="space-y-4">
                  <Card title="Top IPs">
                    <Table cols={[{ key: "ip", label: "IP" }, { key: "packets", label: "Packets" }]} rows={report.top_ips || []} />
                  </Card>
                  <Card title="Top Flows">
                    <Table cols={[
                      { key: "src_ip", label: "Src IP" }, { key: "src_port", label: "Sport" },
                      { key: "dst_ip", label: "Dst IP" }, { key: "dst_port", label: "Dport" },
                      { key: "proto", label: "Proto" }, { key: "fwd_packets", label: "Fwd" },
                      { key: "rev_packets", label: "Rev" }, { key: "fwd_bytes", label: "FwdB" },
                      { key: "rev_bytes", label: "RevB" }, { key: "app", label: "App" },
                    ]} rows={report.flows || []} />
                  </Card>
                </div>
              )}

              {tab === "applications" && (
                <Card title="Applications">
                  <ResponsiveContainer width="100%" height={300}>
                    <BarChart data={report.applications || []} layout="vertical">
                      <XAxis type="number" /><YAxis type="category" dataKey="name" width={120} tick={{ fontSize: 10 }} />
                      <Tooltip /><Bar dataKey="packets" fill="#8b5cf6" />
                    </BarChart>
                  </ResponsiveContainer>
                  <div className="mt-4">
                    <Table cols={[{ key: "name", label: "Application" }, { key: "packets", label: "Packets" }]} rows={report.applications || []} />
                  </div>
                </Card>
              )}

              {tab === "dns" && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <Card title="DNS Query Types">
                      <ResponsiveContainer width="100%" height={240}>
                        <PieChart>
                          <Pie data={report.dns_qtypes || []} dataKey="count" nameKey="type" outerRadius={80} label>
                            {(report.dns_qtypes || []).map((_: any, i: number) => <Cell key={i} fill={COLORS[i % COLORS.length]} />)}
                          </Pie>
                          <Tooltip />
                        </PieChart>
                      </ResponsiveContainer>
                    </Card>
                    <Card title="DNS Response Codes">
                      <ResponsiveContainer width="100%" height={240}>
                        <BarChart data={report.dns_rcodes || []}>
                          <XAxis dataKey="rcode" tick={{ fontSize: 10 }} /><YAxis /><Tooltip /><Bar dataKey="count" fill="#f59e0b" />
                        </BarChart>
                      </ResponsiveContainer>
                    </Card>
                  </div>
                  <Card title="Top DNS Queries">
                    <Table cols={[{ key: "domain", label: "Domain" }, { key: "count", label: "Count" }]} rows={report.dns_queries || []} />
                  </Card>
                  <Card title="SNI Hostnames">
                    <Table cols={[{ key: "host", label: "Host" }, { key: "count", label: "Count" }]} rows={report.sni || []} />
                  </Card>
                </div>
              )}

              {tab === "quic" && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <Card title="QUIC Versions">
                      <ResponsiveContainer width="100%" height={240}>
                        <PieChart>
                          <Pie data={report.quic_versions || []} dataKey="count" nameKey="version" outerRadius={80} label>
                            {(report.quic_versions || []).map((_: any, i: number) => <Cell key={i} fill={COLORS[i % COLORS.length]} />)}
                          </Pie>
                          <Tooltip />
                        </PieChart>
                      </ResponsiveContainer>
                    </Card>
                    <Card title="QUIC Packet Types">
                      <ResponsiveContainer width="100%" height={240}>
                        <BarChart data={report.quic_types || []}>
                          <XAxis dataKey="type" tick={{ fontSize: 10 }} /><YAxis /><Tooltip /><Bar dataKey="count" fill="#06b6d4" />
                        </BarChart>
                      </ResponsiveContainer>
                    </Card>
                  </div>
                </div>
              )}

              {tab === "unknown" && (
                <Card title="Unknown Traffic by Reason">
                  <ResponsiveContainer width="100%" height={300}>
                    <BarChart data={report.unknown_reasons || []} layout="vertical">
                      <XAxis type="number" /><YAxis type="category" dataKey="reason" width={200} tick={{ fontSize: 10 }} />
                      <Tooltip /><Bar dataKey="packets" fill="#ef4444" />
                    </BarChart>
                  </ResponsiveContainer>
                  <div className="mt-2 text-sm text-gray-400">Unknown packets: {fmt(report.unknown_packets)} ({fmtBytes(report.unknown_bytes)})</div>
                </Card>
              )}

              {tab === "devices" && (
                <Card title="Device Inventory">
                  <Table cols={[
                    { key: "id", label: "ID" },
                    { key: "macs", label: "MACs", render: (v: any) => (v || []).join(",") || "—" },
                    { key: "ips", label: "IPs", render: (v: any) => (v || []).join(",") || "—" },
                    { key: "hostnames", label: "Hostnames", render: (v: any) => (v || []).join(",") || "—" },
                    { key: "services", label: "Services", render: (v: any) => (v || []).join(",") || "—" },
                    { key: "first_ts", label: "First" },
                    { key: "last_ts", label: "Last" },
                    { key: "confidence", label: "Conf", render: (v: number) => v >= 2 ? "high" : v === 1 ? "medium" : "low" },
                  ]} rows={report.devices || []} />
                </Card>
              )}

              {tab === "discovery" && (
                <div className="space-y-4">
                  <Card title="ARP"><Table cols={[{ key: "entry", label: "Entry" }, { key: "count", label: "Count" }]} rows={report.arp || []} /></Card>
                  <Card title="mDNS"><Table cols={[{ key: "service", label: "Service" }, { key: "count", label: "Count" }]} rows={report.mdns || []} /></Card>
                  <Card title="SSDP"><Table cols={[{ key: "method", label: "Method" }, { key: "count", label: "Count" }]} rows={report.ssdp || []} /></Card>
                </div>
              )}

              {tab === "timeline" && (
                <Card title="Traffic Over Time">
                  <ResponsiveContainer width="100%" height={320}>
                    <AreaChart data={report.time_buckets || []}>
                      <XAxis dataKey="ts" tick={{ fontSize: 10 }} />
                      <YAxis />
                      <Tooltip />
                      <Legend />
                      <Area type="monotone" dataKey="packets" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.3} />
                      <Area type="monotone" dataKey="unknown" stroke="#ef4444" fill="#ef4444" fillOpacity={0.2} />

                    </AreaChart>
                  </ResponsiveContainer>
                </Card>
              )}

              {tab === "security" && (
                <Card title="Security Observations">
                  <div className="space-y-2 text-sm">
                    <div>High-traffic devices: IPs with &gt;50% of packets.</div>
                    <div>Unknown traffic: {fmt(report.unknown_packets)} packets ({report.packets ? Math.round(report.unknown_packets * 100 / report.packets) : 0}%)</div>
                    <div>DNS NXDOMAIN: {fmt((report.dns_rcodes || []).find((r: any) => r.rcode === "NXDOMAIN")?.count)}</div>
                    <div>High fan-out: IPs with &gt;100 distinct flows as source.</div>
                  </div>
                </Card>
              )}

              {tab === "flows" && (
                <Card title="Top Flows">
                  <Table cols={[
                    { key: "src_ip", label: "Src IP" }, { key: "src_port", label: "Sport" },
                    { key: "dst_ip", label: "Dst IP" }, { key: "dst_port", label: "Dport" },
                    { key: "proto", label: "Proto" }, { key: "fwd_packets", label: "Fwd" },
                    { key: "rev_packets", label: "Rev" }, { key: "fwd_bytes", label: "FwdB" },
                    { key: "rev_bytes", label: "RevB" }, { key: "app", label: "App" },
                  ]} rows={report.flows || []} />
                </Card>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}