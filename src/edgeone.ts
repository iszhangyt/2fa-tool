import { handleDynamicRequest } from "./server/dynamic.ts";
import { EDGEONE_SERVICE_NAME } from "./shared/provider.ts";

export interface EdgeOneEventContext {
  request: Request;
}

export async function handleEdgeOneRequest(
  context: EdgeOneEventContext,
  timestamp = Date.now()
): Promise<Response> {
  const response = await handleDynamicRequest(context.request, {
    serviceName: EDGEONE_SERVICE_NAME,
    timestamp
  });

  return response ?? new Response("Not Found", { status: 404 });
}
