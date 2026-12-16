import { handleAgentRunRequest } from "@/lib/agent-runner";

export const dynamic = "force-dynamic";

export async function POST(req: Request): Promise<Response> {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return Response.json({ error: "Invalid JSON request body." }, { status: 400 });
  }

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return Response.json({ error: "JSON object body is required." }, { status: 400 });
  }

  return handleAgentRunRequest(body as Record<string, unknown>);
}
