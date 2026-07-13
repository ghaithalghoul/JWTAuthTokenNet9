using JWTAuthTokenNet9.Entites;
using Microsoft.EntityFrameworkCore;

namespace JWTAuthTokenNet9.Data
{
    public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
    {
        public DbSet<User> Users { get; set; }
    }
}
