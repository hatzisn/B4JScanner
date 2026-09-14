using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Web.Script.Serialization;

namespace B4JScanner
{
    static class OsvResultParser
    {
        public static List<OsvPackageResult> Parse(string json)
        {
            var list = new List<OsvPackageResult>();
            if (string.IsNullOrWhiteSpace(json)) return list;

            try
            {
                var jss = new JavaScriptSerializer();
                jss.MaxJsonLength = int.MaxValue;
                var root = jss.Deserialize<Dictionary<string, object>>(json);

                foreach (var resultItem in Seq(root, "results"))
                {
                    var result = resultItem as Dictionary<string, object>;
                    if (result == null) continue;

                    foreach (var pkgItem in Seq(result, "packages"))
                    {
                        var pkg = pkgItem as Dictionary<string, object>;
                        if (pkg == null) continue;

                        var pr = new OsvPackageResult();

                        var pkgInfo = Get(pkg, "package") as Dictionary<string, object>;
                        if (pkgInfo != null)
                        {
                            pr.PackageName = Get(pkgInfo, "name")      as string;
                            pr.Version     = Get(pkgInfo, "version")   as string;
                            pr.Ecosystem   = Get(pkgInfo, "ecosystem") as string;
                        }

                        var maxScores = ReadGroupScores(pkg);

                        foreach (var vItem in Seq(pkg, "vulnerabilities"))
                        {
                            var v = vItem as Dictionary<string, object>;
                            if (v == null) continue;

                            var ov = new OsvVuln();
                            ov.Id      = Get(v, "id")      as string;
                            ov.Summary = Get(v, "summary") as string;

                            foreach (object alias in Seq(v, "aliases"))
                                if (alias is string) ov.Aliases.Add((string)alias);

                            var dbSpec = Get(v, "database_specific") as Dictionary<string, object>;
                            string sev = dbSpec != null ? Get(dbSpec, "severity") as string : null;
                            if (string.IsNullOrEmpty(sev) && ov.Id != null && maxScores.ContainsKey(ov.Id))
                                sev = SeverityFromScore(maxScores[ov.Id]);
                            ov.Severity = NormalizeSeverity(sev);

                            ov.FixedVersion = ExtractFixedVersion(v);

                            pr.Vulns.Add(ov);
                        }

                        if (pr.Vulns.Count > 0)
                            list.Add(pr);
                    }
                }
            }
            catch { }

            return list;
        }

        static object Get(Dictionary<string, object> d, string key)
        {
            object v;
            return d != null && d.TryGetValue(key, out v) ? v : null;
        }

        // osv-scanner groups related IDs and reports the max CVSS base score per group
        static Dictionary<string, double> ReadGroupScores(Dictionary<string, object> pkg)
        {
            var scores = new Dictionary<string, double>();
            foreach (var gItem in Seq(pkg, "groups"))
            {
                var g = gItem as Dictionary<string, object>;
                if (g == null) continue;
                double score;
                if (!double.TryParse(Get(g, "max_severity") as string, NumberStyles.Float,
                        CultureInfo.InvariantCulture, out score))
                    continue;
                foreach (object id in Seq(g, "ids"))
                    if (id is string) scores[(string)id] = score;
            }
            return scores;
        }

        // CVSS qualitative rating scale
        static string SeverityFromScore(double score)
        {
            if (score >= 9.0) return "CRITICAL";
            if (score >= 7.0) return "HIGH";
            if (score >= 4.0) return "MEDIUM";
            if (score >  0.0) return "LOW";
            return null;
        }

        static string NormalizeSeverity(string sev)
        {
            if (string.IsNullOrEmpty(sev)) return null;
            sev = sev.Trim().ToUpperInvariant();
            return sev == "MODERATE" ? "MEDIUM" : sev;
        }

        static string ExtractFixedVersion(Dictionary<string, object> vuln)
        {
            foreach (var affectedItem in Seq(vuln, "affected"))
            {
                var affected = affectedItem as Dictionary<string, object>;
                if (affected == null) continue;

                foreach (var rangeItem in Seq(affected, "ranges"))
                {
                    var range = rangeItem as Dictionary<string, object>;
                    if (range == null) continue;

                    // Only look at ECOSYSTEM ranges — these carry the package version
                    string rangeType = Get(range, "type") as string;
                    if (!string.Equals(rangeType, "ECOSYSTEM", StringComparison.OrdinalIgnoreCase))
                        continue;

                    foreach (var eventItem in Seq(range, "events"))
                    {
                        var ev = eventItem as Dictionary<string, object>;
                        if (ev == null) continue;
                        string fixed_ = Get(ev, "fixed") as string;
                        if (!string.IsNullOrEmpty(fixed_))
                            return fixed_;
                    }
                }
            }
            return null;
        }

        // Handles both object[] and ArrayList (JavaScriptSerializer can return either)
        static IEnumerable Seq(Dictionary<string, object> d, string key)
        {
            var v = Get(d, key);
            if (v is IEnumerable && !(v is string)) return (IEnumerable)v;
            return new object[0];
        }
    }
}
