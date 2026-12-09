# edge-api-security-engine
A Java API security policy engine that rate-limits requests, authenticates users, enforces object ownership, and validates request schemas.  
CSC 138 Project 4   
  
I implemented EdgePolicy.java. The rest of the files were provided by the project scaffolding.  
This project implements a defense-in-depth API gateway policy using a per-IP token-bucket rate limiter, token-based authentication, role-based authorization, and protection against broken object-level authorization. It validates user and order routes, enforces strict request schemas, returns appropriate allow or denial decisions, and processes trace files to test rate limits, authentication failures, authorization violations, and malformed requests.  
  
__Worked Trace Walkthrough__
`$ java Main test_tr/mixed.trace`  
> DENY req=0 ip=10.0.0.9 method=GET path=/users/bob/profile status=403 reason=BOLA_FORBIDDEN  
> DENY req=1 ip=10.0.0.9 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID  
> DENY req=2 ip=10.0.0.9 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT  
> ALLOW req=3 ip=10.0.0.2 user=bob method=POST path=/orders/bob status=200  
> STATS total=4 allowed=1 denied=3 rate_limited=1 auth_denied=1 schema_denied=1  
  
