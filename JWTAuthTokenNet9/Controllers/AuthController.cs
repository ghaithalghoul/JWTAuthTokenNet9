using JWTAuthTokenNet9.Dto;
using JWTAuthTokenNet9.Entites;
using JWTAuthTokenNet9.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace JWTAuthTokenNet9.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuthController(IAuthService authService) : ControllerBase
    {
        
        [HttpPost("register")]
        public async Task<ActionResult<User>> Register(UserDto requst)
        {
            var user = await authService.RegisterAsync(requst);
            if (user is null) return BadRequest("user already exist");
            return Ok(user);
        }
        
        [HttpPost("login")]
        public async Task<ActionResult<TokenResponseDto>> Login(UserDto requst)
        {
            var resualt = await authService.LoginAsync(requst);
            if (resualt is null) return BadRequest("invalid username or password");
            return Ok(resualt);
        }
        [HttpPost("refresh-token")]
        public async Task<ActionResult<TokenResponseDto>> RefreshToken(RefreshTokenRequstDto requst)
        {
            var result = await authService.RefreshTokenAsync(requst);
            if (result is null || result.AccessToken is null 
                || result.RefreshToken is null) return Unauthorized("Invalid RefreshToken");
            return Ok(result);
        }
        [Authorize]
        [HttpGet]
        public IActionResult AuthorizeOnlyEndpint()
        {
            return Ok("you are authorized");
        }
        [Authorize(Roles = "Admin")]
        [HttpGet("admin-only")]
        public IActionResult AdminOnlyEndpint()
        {
            return Ok("you are admin");
        }
    }
}
