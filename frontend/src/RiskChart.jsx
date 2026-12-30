
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";

export default function RiskChart({ data }) {
  if (!data.length) {
    return (
      <div className="empty-state">
        <p>No timestamped event data available.</p>
      </div>
    );
  }

  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={data}>
        <defs>
          <linearGradient id="riskGradient" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#8b5cf6" stopOpacity={0.35} />
            <stop offset="100%" stopColor="#8b5cf6" stopOpacity={0} />
          </linearGradient>
        </defs>

        <CartesianGrid strokeDasharray="3 3" stroke="#263047" />

        <XAxis dataKey="name" stroke="#7d8ba5" tickLine={false} />

        <YAxis stroke="#7d8ba5" tickLine={false} domain={[0, 100]} />

        <Tooltip
          contentStyle={{
            background: "#111a2b",
            border: "1px solid #26344c",
            borderRadius: "10px",
            color: "#e5e7eb",
          }}
        />

        <Area
          type="monotone"
          dataKey="risk"
          name="Average Risk"
          stroke="#9b7aff"
          fill="url(#riskGradient)"
          strokeWidth={3}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
