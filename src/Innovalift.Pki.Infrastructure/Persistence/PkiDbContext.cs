using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Innovalift.Pki.Infrastructure.Persistence;

/// <summary>
/// Issuance ledger context (spec §9). The filtered unique indexes are the
/// final arbiter of P9 under concurrency: at most one live (Status='Issued')
/// row per (profile, cn) and per key fingerprint.
/// </summary>
public class PkiDbContext(DbContextOptions<PkiDbContext> options) : DbContext(options)
{
    public const string LiveCnIndexName = "UX_IssuedCertificates_Live_Profile_Cn";
    public const string LiveKeyIndexName = "UX_IssuedCertificates_Live_KeyFingerprint";

    public DbSet<IssuedCertificateEntity> IssuedCertificates => Set<IssuedCertificateEntity>();
    public DbSet<AuthorizationEntryEntity> AuthorizationEntries => Set<AuthorizationEntryEntity>();
    public DbSet<AuditEventEntity> AuditEvents => Set<AuditEventEntity>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<IssuedCertificateEntity>(entity =>
        {
            entity.ToTable("IssuedCertificates");
            entity.Property(e => e.Profile).HasMaxLength(128);
            entity.Property(e => e.Cn).HasMaxLength(256);
            entity.Property(e => e.SerialNumber).HasMaxLength(64);
            entity.Property(e => e.FingerprintSha256).HasMaxLength(64);
            entity.Property(e => e.PublicKeyFingerprint).HasMaxLength(64);
            entity.Property(e => e.Subject).HasMaxLength(1024);
            entity.Property(e => e.Status).HasMaxLength(16);
            entity.Property(e => e.RevocationReason).HasMaxLength(64);
            entity.Property(e => e.RevocationNote).HasMaxLength(1024);
            entity.Property(e => e.ClientName).HasMaxLength(256);
            entity.Property(e => e.CallerIdentity).HasMaxLength(512);
            entity.Property(e => e.MetadataJson).HasMaxLength(2048);

            entity.HasIndex(e => e.SerialNumber).IsUnique()
                .HasDatabaseName("UX_IssuedCertificates_SerialNumber");
            entity.HasIndex(e => e.FingerprintSha256).IsUnique()
                .HasDatabaseName("UX_IssuedCertificates_FingerprintSha256");

            // P9 must survive concurrent requests (spec §9): DB-level filtered unique indexes.
            entity.HasIndex(e => new { e.Profile, e.Cn }).IsUnique()
                .HasDatabaseName(LiveCnIndexName)
                .HasFilter("[Status] = 'Issued'");
            entity.HasIndex(e => e.PublicKeyFingerprint).IsUnique()
                .HasDatabaseName(LiveKeyIndexName)
                .HasFilter("[Status] = 'Issued'");

            entity.HasIndex(e => new { e.ClientName, e.IssuedAtUtc })
                .HasDatabaseName("IX_IssuedCertificates_Client_IssuedAt");
        });

        modelBuilder.Entity<AuthorizationEntryEntity>(entity =>
        {
            entity.ToTable("AuthorizationEntries");
            entity.Property(e => e.Profile).HasMaxLength(128);
            entity.Property(e => e.Cn).HasMaxLength(256);
            entity.Property(e => e.CreatedBy).HasMaxLength(256);
            entity.Property(e => e.ConsumedBySerialNumber).HasMaxLength(64);
            entity.HasIndex(e => new { e.Profile, e.Cn });
        });

        modelBuilder.Entity<AuditEventEntity>(entity =>
        {
            entity.ToTable("AuditEvents");
            entity.Property(e => e.Action).HasMaxLength(32);
            entity.Property(e => e.Outcome).HasMaxLength(64);
            entity.Property(e => e.ClientName).HasMaxLength(256);
            entity.Property(e => e.CallerIdentity).HasMaxLength(512);
            entity.Property(e => e.Profile).HasMaxLength(128);
            entity.Property(e => e.Cn).HasMaxLength(256);
            entity.Property(e => e.SerialNumber).HasMaxLength(64);
            entity.HasIndex(e => e.TimestampUtc);
        });

        // SQLite (tests) cannot compare or order DateTimeOffset columns.
        // All timestamps in this schema are UTC, so the binary (ticks+offset)
        // encoding preserves chronological ordering. Runs after entity
        // configuration so every property is already part of the model.
        if (Database.ProviderName == "Microsoft.EntityFrameworkCore.Sqlite")
        {
            var converter = new DateTimeOffsetToBinaryConverter();
            foreach (var entityType in modelBuilder.Model.GetEntityTypes())
            {
                foreach (var property in entityType.GetProperties())
                {
                    if (property.ClrType == typeof(DateTimeOffset) || property.ClrType == typeof(DateTimeOffset?))
                    {
                        property.SetValueConverter(converter);
                    }
                }
            }
        }
    }
}
