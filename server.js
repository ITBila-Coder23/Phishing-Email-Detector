import express from "express";
import cors from "cors";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));

const KEYWORDS = [
  "urgent","verify your account","verify account","login","password","confirm","update","click link",
  "unusual activity","limited time","suspend","gift card","invoice","payment","reset","2fa",
  "security alert","wire transfer","bank","crypto","wallet","authenticate","otp","prize","winner",
  "lucky","docu-sign","docusign"
];
const BRAND_DOMAINS = ["paypal.com","microsoft.com","apple.com","google.com","facebook.com","amazon.com","fnb.co.za","absa.co.za","standardbank.co.za","capitecbank.co.za"];

function extractUrls(text=""){
  const urls = new Set();
  const regex = /((https?:\/\/|www\.)[^\s<>"')]+)|<a\s+[^>]*href=["']([^"']+)["'][^>]*>(.*?)<\/a>/gi;
  let m;
  while ((m = regex.exec(text))){
    if (m[1]) urls.add(m[1]);
    else if (m[3]) urls.add(m[3]);
  }
  return [...urls];
}
function toDomain(u){
  try { if(!/^https?:\/\//i.test(u)) u="http://"+u; return new URL(u).hostname.toLowerCase(); } catch { return null; }
}
function looksSuspiciousDomain(domain){
  if (!domain) return false;
  if (domain.endsWith(".zip") || domain.endsWith(".mov")) return true;
  for (const b of BRAND_DOMAINS){
    const brand = b.split(".")[0];
    if (domain.includes(brand) && !domain.endsWith(b)) return true;
  }
  if (domain.split(".").length >= 5) return true;
  if (/[^\x00-\x7F]/.test(domain)) return true;
  return false;
}
function findHeader(lineName, text=""){
  const re = new RegExp(`^${lineName}:\\s*(.+)$`, "gmi");
  const m = re.exec(text);
  return m ? m[1].trim() : null;
}
function analyzeEmail(text=""){
  const out = { score:0, verdict:"LOW", reasons:[], urls:[], suspiciousDomains:[], keywords:[], headers:{}, attachments:[] };
  const from = findHeader("From", text);
  const replyTo = findHeader("Reply-To", text);
  const subject = findHeader("Subject", text);
  out.headers = { from, replyTo, subject };

  const urls = extractUrls(text);
  out.urls = urls;
  const domains = urls.map(toDomain).filter(Boolean);
  const sus = domains.filter(looksSuspiciousDomain);
  if (urls.length){ out.score += Math.min(20, urls.length*3); out.reasons.push(`Contains ${urls.length} link(s)`); }
  if (sus.length){ out.score += Math.min(30, sus.length*8); out.reasons.push(`Suspicious domain(s): ${[...new Set(sus)].slice(0,5).join(", ")}`); }
  out.suspiciousDomains = [...new Set(sus)];

  const lower = text.toLowerCase();
  const hits = KEYWORDS.filter(k=>lower.includes(k));
  if (hits.length){ out.keywords = hits; out.score += Math.min(25, hits.length*4); out.reasons.push(`Sensitive keywords: ${hits.join(", ")}`); }

  if (from && replyTo && replyTo !== from){ out.score += 10; out.reasons.push("Reply-To differs from From"); }
  if (from && /<[^\s@]+@[^\s@]+>/.test(from) === false){ out.score += 5; out.reasons.push("From header not in standard format"); }

  if (/[^\x00-\x7F]/.test(text)){ out.score += 5; out.reasons.push("Contains non‑ASCII characters"); }

  const attRegex = /\\b([\\w-]+\\.(?:exe|scr|bat|cmd|vbs|js|jar|msi|zip|html|htm))\\b/gi;
  const atts = new Set();
  let m;
  while ((m = attRegex.exec(text))) atts.add(m[1]);
  if (atts.size){ out.attachments=[...atts]; out.score += Math.min(20, atts.size*5); out.reasons.push(`Mentions risky attachment(s): ${out.attachments.join(", ")}`); }

  out.score = Math.max(0, Math.min(100, out.score));
  if (out.score >= 70) out.verdict="HIGH";
  else if (out.score >= 40) out.verdict="MEDIUM";
  else out.verdict="LOW";
  return out;
}

app.post("/api/analyze", (req,res)=>{
  const { text } = req.body || {};
  if (typeof text !== "string" || !text.trim()) return res.status(400).json({ error:"Provide email text." });
  return res.json(analyzeEmail(text));
});

app.use(express.static(path.join(__dirname, "dist")));
app.get("*", (req,res)=> res.sendFile(path.join(__dirname,"dist","index.html")));

const PORT = process.env.PORT || 3000;
app.listen(PORT, ()=> console.log(`Phishing Email Detector running on http://localhost:${PORT}`));
