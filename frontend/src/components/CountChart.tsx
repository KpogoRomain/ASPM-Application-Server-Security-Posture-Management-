import { Bar, BarChart, ResponsiveContainer, XAxis, YAxis } from "recharts";

/** A bar chart with its figures listed as text, so nothing depends on seeing the chart. */
export function CountChart({ title, data }: { title: string; data: { name: string; count: number }[] }) {
  return (
    <figure className="space-y-3 rounded-lg border border-border bg-card p-4">
      <figcaption className="font-medium">{title}</figcaption>
      <div className="h-40" aria-hidden="true">
        <ResponsiveContainer width="100%" height="100%">
          {/* No keyboard layer: the chart is hidden from assistive technology, so nothing inside it may take focus. */}
          <BarChart data={data} accessibilityLayer={false}>
            <XAxis dataKey="name" tick={{ fill: "var(--color-muted-foreground)", fontSize: 12 }} interval={0} />
            <YAxis allowDecimals={false} width={32} tick={{ fill: "var(--color-muted-foreground)", fontSize: 12 }} />
            <Bar dataKey="count" fill="var(--color-primary)" isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <dl className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        {data.map((d) => <div key={d.name} className="flex gap-1"><dt className="text-muted-foreground">{d.name}:</dt><dd>{d.count}</dd></div>)}
      </dl>
    </figure>
  );
}
