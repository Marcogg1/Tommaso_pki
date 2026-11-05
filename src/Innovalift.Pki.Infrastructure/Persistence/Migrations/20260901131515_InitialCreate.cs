using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Innovalift.Pki.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AuditEvents",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    TimestampUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Action = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    Outcome = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    ClientName = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    CallerIdentity = table.Column<string>(type: "nvarchar(512)", maxLength: 512, nullable: false),
                    Profile = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    Cn = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: true),
                    SerialNumber = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    DetailJson = table.Column<string>(type: "nvarchar(max)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AuditEvents", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "AuthorizationEntries",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Profile = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    Cn = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    ValidUntilUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    CreatedBy = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    CreatedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    ConsumedBySerialNumber = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AuthorizationEntries", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "IssuedCertificates",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Profile = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    Cn = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    SerialNumber = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    FingerprintSha256 = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    PublicKeyFingerprint = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    Subject = table.Column<string>(type: "nvarchar(1024)", maxLength: 1024, nullable: false),
                    NotBeforeUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    NotAfterUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Status = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                    RevokedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    RevocationReason = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    RevocationNote = table.Column<string>(type: "nvarchar(1024)", maxLength: 1024, nullable: true),
                    IssuedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    ClientName = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    CallerIdentity = table.Column<string>(type: "nvarchar(512)", maxLength: 512, nullable: false),
                    MetadataJson = table.Column<string>(type: "nvarchar(2048)", maxLength: 2048, nullable: true),
                    CertificatePem = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    ChainPem = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_IssuedCertificates", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AuditEvents_TimestampUtc",
                table: "AuditEvents",
                column: "TimestampUtc");

            migrationBuilder.CreateIndex(
                name: "IX_AuthorizationEntries_Profile_Cn",
                table: "AuthorizationEntries",
                columns: new[] { "Profile", "Cn" });

            migrationBuilder.CreateIndex(
                name: "IX_IssuedCertificates_Client_IssuedAt",
                table: "IssuedCertificates",
                columns: new[] { "ClientName", "IssuedAtUtc" });

            migrationBuilder.CreateIndex(
                name: "UX_IssuedCertificates_FingerprintSha256",
                table: "IssuedCertificates",
                column: "FingerprintSha256",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "UX_IssuedCertificates_Live_KeyFingerprint",
                table: "IssuedCertificates",
                column: "PublicKeyFingerprint",
                unique: true,
                filter: "[Status] = 'Issued'");

            migrationBuilder.CreateIndex(
                name: "UX_IssuedCertificates_Live_Profile_Cn",
                table: "IssuedCertificates",
                columns: new[] { "Profile", "Cn" },
                unique: true,
                filter: "[Status] = 'Issued'");

            migrationBuilder.CreateIndex(
                name: "UX_IssuedCertificates_SerialNumber",
                table: "IssuedCertificates",
                column: "SerialNumber",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AuditEvents");

            migrationBuilder.DropTable(
                name: "AuthorizationEntries");

            migrationBuilder.DropTable(
                name: "IssuedCertificates");
        }
    }
}
