import java.util.HashMap;
import java.util.Map;

public class EdgePolicy {

    private static final class TokenInfo {
        final String userId;
        final String role;

        TokenInfo(String userId, String role) {
            this.userId = userId;
            this.role = role;
        }
    }

    private static final class TokenBucket {
        double tokens;
        long lastMs;

        TokenBucket(double tokens, long lastMs) {
            this.tokens = tokens;
            this.lastMs = lastMs;
        }
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
        this.bucketCapacity = capacity;
        this.refillPerSec = refillPerSec;
    }
/////
    public void registerToken(String token, String userId, String role) {
        tokens.put(token, new TokenInfo(userId, role));
    }

    /*
     * TODO (Stage 1): Per-IP token-bucket rate limiter.
     * - Look up 'ip' in 'buckets'. If absent, create a new TokenBucket starting
     *   full (tokens = bucketCapacity, lastMs = nowMs).
     * - Otherwise, compute elapsedSec = Math.max(0.0, (nowMs - lastMs) / 1000.0),
     *   refill tokens up to bucketCapacity, and update lastMs = nowMs.
     * - If tokens >= 1.0, consume 1.0 token and return true; else return false.
     */
    public boolean allowRateLimit(String ip, long nowMs) {
    	TokenBucket bucket = buckets.get(ip);
    	if(buckets.get(ip) == null) {
    		buckets.put(ip, new TokenBucket(bucketCapacity, nowMs));
    		bucket = buckets.get(ip);
    	} else {
    		double elapsedSec = Math.max(0.0, (double)(nowMs - bucket.lastMs) / 1000.0);
    		
    		bucket.tokens = Math.min(bucketCapacity, bucket.tokens + elapsedSec * refillPerSec);
    		bucket.lastMs = nowMs;
    	}
    	
    	if(bucket.tokens >= 1.0) {
    		bucket.tokens -= 1.0;
    		return true;
    	}
        return false;
    }

    /*
     * TODO (Stage 2): Authentication and BOLA ownership check.
     * - Return "UNAUTHENTICATED" if token is null, "-", or not in 'tokens'.
     * - Parse path segments after leading '/'. Valid routes start with "users"
     *   or "orders" and have a non-empty second segment (<owner>). Otherwise
     *   return "UNKNOWN_ROUTE".
     * - Fail closed: return "BOLA_FORBIDDEN" unless info.role.equals("admin")
     *   or info.userId.equals(owner).
     * - Return "OK" when authorized.
     */
    public String checkAuthAndBola(String token, String path) {
    	if(token == null || token.equals("-") || tokens.get(token) == null) {
    		return "UNAUTHENTICATED";
    	}
    	
        if(path == null || !path.startsWith("/")) {
        	return "UNKNOWN_ROUTE";
        }
        
        String[] parsePath = path.substring(1).split("/", -1);
        if(parsePath.length < 2 || !(parsePath[0].equals("users") || parsePath[0].equals("orders")) || parsePath[1].isEmpty()) {
        	return "UNKNOWN_ROUTE";
        }
        
        String owner = parsePath[1];
        TokenInfo info = tokens.get(token);
        if(info.userId.equals(owner) || info.role.equals("admin")) {
        	return "OK";
        }
        return "BOLA_FORBIDDEN";
    }

    /*
     * TODO (Stage 3): Positive-allowlist schema validation.
     * - For GET: return true only if body is null, empty, or "-".
     * - For POST to "/orders/...": body must contain semicolon-separated
     *   key=value pairs with no duplicate keys and ONLY the keys "item" and
     *   "amount" (both required).
     *   - "item": 1..32 characters, only [A-Za-z0-9_-].
     *   - "amount": integer in [1, 10000].
     * - Any other method, route, or malformed body returns false.
     */
    public boolean validateSchema(String method, String path, String body) {
    	if(method.equals("GET")) {
    		return (body == null || body.isEmpty() || body.equals("-"));
    	} else if (method.equals("POST") && path.startsWith("/orders/")) {
    		if (body != null && !body.isEmpty() && !body.equals("-")) {
    			String[] schema = body.split(";", -1);
    			Map<String, String> schemaMap = new HashMap<>();
    			
    			for(String s : schema) {
    				String[] keyValuePair = s.split("=");
    				if(keyValuePair.length != 2 || schemaMap.containsKey(keyValuePair[0]) || !(keyValuePair[0].equals("item") || keyValuePair[0].equals("amount"))) {
    					return false;
    				}
    				schemaMap.put(keyValuePair[0], keyValuePair[1]);
    			}
    			
    			String itemValue = schemaMap.get("item");
    			String amountValue = schemaMap.get("amount");
    			if(itemValue == null || amountValue == null) {
    				return false;
    			}
    			
    			if(!(itemValue.matches("[A-Za-z0-9_-]{1,32}"))) {
    				return false;
    			}
    			
    			try {
    				int amountValueInt = Integer.parseInt(amountValue);
    				if(amountValueInt >= 1 && amountValueInt <= 10000) {
    					return true;
    				}
    			} catch (NumberFormatException e) {
					System.out.println("NumberFormatException: " + e);
				}
    		}
    	}
    	
        return false;
    }

    /*
     * TODO (Stage 4): Evaluate the full defense-in-depth pipeline in order:
     * 1. allowRateLimit(req.ip, req.timestampMs) -> false => DENY 429 "RATE_LIMIT"
     * 2. checkAuthAndBola(req.token, req.path):
     *      "UNAUTHENTICATED" => DENY 401 "UNAUTHENTICATED"
     *      any non-"OK"      => DENY 403 <reason>
     * 3. validateSchema(req.method, req.path, req.body) -> false => DENY 400 "SCHEMA_INVALID"
     * 4. Otherwise => ALLOW 200 "OK" with the authenticated user's userId.
     */
    public Main.Decision evaluate(Main.Request req) {
    	String reason;
    	if(allowRateLimit(req.ip, req.timestampMs) == false) {
    		return new Main.Decision(false, 429, "RATE_LIMIT", null);
    	} else if(!(reason = checkAuthAndBola(req.token, req.path)).equals("OK")) {
    		if(reason.equals("UNAUTHENTICATED")) {
    			return new Main.Decision(false, 401, "UNAUTHENTICATED", null);
    		}
    		return new Main.Decision(false, 403, reason, null);
    	} else if(validateSchema(req.method, req.path, req.body) == false) {
    		return new Main.Decision(false, 400, "SCHEMA_INVALID", null);
    	}
    	return new Main.Decision(true, 200, "OK", tokens.get(req.token).userId);
    }
}
