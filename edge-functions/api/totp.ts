import {
  handleEdgeOneRequest,
  type EdgeOneEventContext
} from "../../src/edgeone.ts";

export default function onRequest(context: EdgeOneEventContext): Promise<Response> {
  return handleEdgeOneRequest(context);
}
