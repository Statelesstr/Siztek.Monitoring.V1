using Central.DB.Insert.Service;

var builder = Host.CreateApplicationBuilder(args);

// Windows Service olarak çalışabilmesini sağlar.
// Visual Studio / console çalışmasını bozmaz.
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "Siztek Central DB Insert Service";
});

builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
