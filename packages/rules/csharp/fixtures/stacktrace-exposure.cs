using System;

namespace Fixtures
{
    public class StacktraceExposure
    {
        public void Handle(Exception ex)
        {
            Response.Write(ex.StackTrace); // expect-finding: cs.stacktrace-exposure covers: System.Web HttpResponse
        }

        public object HandleCore(Exception ex)
        {
            return BadRequest(ex.StackTrace); // expect-finding: cs.stacktrace-exposure covers: ASP.NET Core MVC
        }

        // Hardened: generic message.
        public void HandleSafe(Exception ex)
        {
            Response.Write("Internal error");
        }

        // Phase 2: ProblemDetails results, and ex.ToString() (message plus stack trace) as a source.
        public object HandleProblem()
        {
            try { Work(); }
            catch (Exception ex)
            {
                return Problem(detail: ex.ToString()); // expect-finding: cs.stacktrace-exposure covers: ASP.NET Core ProblemDetails
            }
            return null;
        }

        public IResult HandleResultsProblem(Exception ex)
        {
            return Results.Problem(ex.StackTrace); // expect-finding: cs.stacktrace-exposure covers: ASP.NET Core ProblemDetails
        }

        public IResult HandleTypedProblem()
        {
            try { Work(); }
            catch (InvalidOperationException exception)
            {
                return TypedResults.Problem(exception.ToString(), statusCode: 500); // expect-finding: cs.stacktrace-exposure covers: ASP.NET Core ProblemDetails
            }
            return null;
        }

        // Hardened: a generic detail; ToString() of a non-exception value.
        public object HandleProblemSafe(Guid id)
        {
            try { Work(); }
            catch (Exception ex)
            {
                _logger.LogError(ex, "failed");
                return Problem(detail: "An unexpected error occurred.", instance: id.ToString());
            }
            return Results.Problem(id.ToString());
        }
    }
}
