import { handleMarketBriefRequest } from "@/lib/mpp-market-brief";

export const dynamic = "force-dynamic";

export async function GET(req: Request): Promise<Response> {
  return handleMarketBriefRequest(req);
}
