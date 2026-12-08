using System;
using Microsoft.AspNetCore.Http;

namespace Fixtures
{
    public class DebugEnabled
    {
        public void Configure(Microsoft.AspNetCore.Builder.IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // expect-finding: cs.debug-enabled covers: ASP.NET Core
        }

        // Hardened (Plan 9): development-only, braced and unbraced.
        public void ConfigureDev(Microsoft.AspNetCore.Builder.IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
            {
                app.UseDeveloperExceptionPage();
            }
            if (env.IsDevelopment()) app.UseDeveloperExceptionPage();
        }

        // Hardened.
        public void ConfigureSafe(Microsoft.AspNetCore.Builder.IApplicationBuilder app)
        {
            app.UseExceptionHandler("/Error");
        }
    }
}
