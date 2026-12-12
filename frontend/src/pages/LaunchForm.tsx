import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { useNavigate } from "react-router";
import { z } from "zod";
import { useApiQuery } from "../api/queries";
import { ApiError, describeError, isApiError } from "../api/errors";
import { useAuth } from "../auth/AuthProvider";
import { AuthorizationBadge } from "../components/AuthorizationBadge";
import { Section } from "../components/data";
import { Button } from "../components/ui/button";
import { SelectField } from "../components/ui/select";
import { describeLaunchError, toRequest } from "../lib/scans";
import type { Asset, Scan, ScanTool } from "../types/schemas";

const schema = z.object({
  asset_id: z.string().min(1, "Choose an asset"),
  scanner: z.string().min(1, "Choose a scanner"),
  profile: z.string().min(1, "Choose a profile"),
  target: z.string(),
});
type Form = z.infer<typeof schema>;

/** Everything the asset may be scanned at: its own targets, nothing typed in by hand. */
export const assetTargets = (a: Asset) =>
  [a.targets.prod_url, a.targets.preprod_url, a.targets.repo, ...a.targets.images, ...a.targets.hosts, ...a.targets.servers].filter((t): t is string => !!t);

/** There is deliberately no environment field: the profile decides it and the server derives it. */
export function LaunchForm() {
  const { api } = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const assets = useApiQuery<Asset[]>("/assets", { page: 1, page_size: 200, status: "active", sort: "name" });
  const tools = useApiQuery<ScanTool[]>("/scans/tools");
  const { register, handleSubmit, watch, setValue, formState: { errors } } =
    useForm<Form>({ resolver: zodResolver(schema), defaultValues: { asset_id: "", scanner: "", profile: "", target: "" } });
  const launch = useMutation({
    mutationFn: async (values: Form) => (await api.post<Scan>("/scans", toRequest(values))).data,
    gcTime: 0,
    onSuccess: async (scan) => {
      await queryClient.invalidateQueries({ predicate: (q) => q.queryKey[0] === "api" && String(q.queryKey[1]).startsWith("/scans") });
      navigate(`/scans/${encodeURIComponent(scan.id)}`);
    },
  });

  const [assetId, scanner, profileName] = watch(["asset_id", "scanner", "profile"]);
  const asset = assets.data?.data.find((a) => a.id === assetId);
  const tool = tools.data?.data.find((t) => t.tool === scanner);
  const profile = tool?.profiles.find((p) => p.name === profileName);
  const loadFailed = assets.isError || tools.isError;

  return (
    <Section title="Launch a scan">
      <form noValidate aria-label="Launch a scan" className="grid max-w-xl gap-4" onSubmit={handleSubmit((v) => launch.mutate(v))}>
        {loadFailed && <p role="alert" className="text-sm text-danger">{describeError(assets.error ?? tools.error)}</p>}
        {launch.error && (
          <p role="alert" className="rounded-md border border-danger p-3 text-sm text-danger">
            {isApiError(launch.error) ? describeLaunchError(launch.error as ApiError) : describeError(launch.error)}
          </p>
        )}
        <SelectField label="Asset" error={errors.asset_id?.message} {...register("asset_id", { onChange: () => setValue("target", "") })}>
          <option value="">Choose an asset</option>
          {assets.data?.data.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
        </SelectField>
        <SelectField label="Scanner" error={errors.scanner?.message} {...register("scanner", { onChange: () => setValue("profile", "") })}>
          <option value="">Choose a scanner</option>
          {tools.data?.data.map((t) => <option key={t.tool} value={t.tool}>{t.tool}</option>)}
        </SelectField>
        <SelectField label="Profile" error={errors.profile?.message}
                     hint={profile ? `Environment: ${profile.environment}. It follows from the profile and cannot be changed.` : undefined}
                     {...register("profile")}>
          <option value="">Choose a profile</option>
          {tool?.profiles.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
        </SelectField>
        <SelectField label="Target (optional)" hint="Leave empty to let the server choose the default target."
                     {...register("target")}>
          <option value="">Default</option>
          {asset && assetTargets(asset).map((t) => <option key={t} value={t}>{t}</option>)}
        </SelectField>
        {asset && ["zap", "gvm"].includes(scanner) && <AuthorizationBadge authorization={asset.authorization} />}
        <div><Button type="submit" disabled={launch.isPending || assets.isPending || tools.isPending}>Request scan</Button></div>
      </form>
    </Section>
  );
}
